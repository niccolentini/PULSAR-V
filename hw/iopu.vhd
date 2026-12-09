-- PULSAR-V IO-Protection Unit (IOPU)
-- Minimal IOPMP-inspired I/O memory-protection unit for the ZCU102 prototype.
--
-- Two interfaces:
--   (1) AXI4-Lite slave  : firmware configures + measures the region table.
--       Register map is the one documented below, so the firmware in
--       firmware/iopu.c is unchanged from simulation to hardware.
--   (2) Enforcement port : a simple (addr, we, valid) -> allow check placed on
--       the DMA master's write path. On a real AXI interconnect this drives a
--       DECERR/SLVERR when allow=0; here it is exposed as a clean grant signal
--       so it is trivially testable and reusable by an AXI wrapper.
--
-- Register map (byte offsets):
--   0x00 CTRL      bit0 ENABLE, bit1 LOCK (config immutable until reset)
--   0x04 NREGIONS  RO
--   0x08 RSTCOUNT  RO, monotonic reset counter (survives ARESETN by design)
--   0x0C COMMIT    W: bit0 latches the commit snapshot (one-shot until reset)
--                  R: bit0 = snapshot valid
--   0x10+i*0x10 : BASE, MASK(NAPOT), PERM(bit0 dma_r, bit1 dma_w), rsvd
--   0x80+       : the same map, read-only, as it stood at the commit.
--                 Any config register + 0x80 reads its value at the commit:
--                 0x80 CTRL@commit, 0x88 RSTCOUNT@commit,
--                 0x90+i*0x10 BASE/MASK/PERM@commit.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity iopu is
  generic (
    NREGIONS : natural := 4
  );
  port (
    ACLK    : in  std_logic;
    ARESETN : in  std_logic;

    -- AXI4-Lite config slave (8-bit address space is enough for the map)
    S_AWADDR  : in  std_logic_vector(7 downto 0);
    S_AWVALID : in  std_logic;
    S_AWREADY : out std_logic;
    S_WDATA   : in  std_logic_vector(31 downto 0);
    S_WSTRB   : in  std_logic_vector(3 downto 0);
    S_WVALID  : in  std_logic;
    S_WREADY  : out std_logic;
    S_BRESP   : out std_logic_vector(1 downto 0);
    S_BVALID  : out std_logic;
    S_BREADY  : in  std_logic;
    S_ARADDR  : in  std_logic_vector(7 downto 0);
    S_ARVALID : in  std_logic;
    S_ARREADY : out std_logic;
    S_RDATA   : out std_logic_vector(31 downto 0);
    S_RRESP   : out std_logic_vector(1 downto 0);
    S_RVALID  : out std_logic;
    S_RREADY  : in  std_logic;

    -- Enforcement check port (place on the DMA master's write path)
    CHK_VALID : in  std_logic;
    CHK_ADDR  : in  std_logic_vector(31 downto 0);
    CHK_WE    : in  std_logic;                        -- 1 = write, 0 = read
    CHK_ALLOW : out std_logic
  );
end entity;

architecture rtl of iopu is
  type word_array is array (natural range <>) of std_logic_vector(31 downto 0);

  signal ctrl         : std_logic_vector(31 downto 0) := (others => '0');
  signal region_base  : word_array(0 to NREGIONS-1) := (others => (others => '0'));
  signal region_mask  : word_array(0 to NREGIONS-1) := (others => (others => '0'));
  signal region_perm  : word_array(0 to NREGIONS-1) := (others => (others => '0'));

  constant CTRL_ENABLE : integer := 0;
  constant CTRL_LOCK   : integer := 1;
  constant PERM_DMA_R  : integer := 0;
  constant PERM_DMA_W  : integer := 1;

  -- AXI-Lite handshake
  signal awready_i : std_logic := '0';
  signal wready_i  : std_logic := '0';
  signal bvalid_i  : std_logic := '0';
  signal arready_i : std_logic := '0';
  signal rvalid_i  : std_logic := '0';
  signal rdata_i   : std_logic_vector(31 downto 0) := (others => '0');

  -- Monotonic reset counter, deliberately OUTSIDE the reset domain.
  --
  -- The sufficiency argument needs to rule out a reset inside the
  -- commit->attestation window: a reset clears the IOPU lock, which would
  -- otherwise let an adversary unlock, reconfigure, write, restore and re-lock
  -- while both config snapshots still agree. These flip-flops carry no reset
  -- branch, so they hold their value across ARESETN and are cleared only by
  -- reconfiguration or power cycle. Firmware samples this at the commit and
  -- again at attestation; a difference means the window was not reset-free.
  --
  -- Prototype limitation: surviving core reset is enough here, but a
  -- deployable version needs non-volatile backing so it also survives power
  -- cycling (see the README).
  signal rst_count : unsigned(31 downto 0) := (others => '0');
  signal rst_n_q   : std_logic := '0';

  -- The commit snapshot: the gate's record of its own history.
  --
  -- cfg@T_a and rst@T_a are read live, but cfg@T_c cannot be re-derived at
  -- attestation time. If firmware reported it, a forged cfg@T_c would pass
  -- freshness and a forged rst@T_c would pass continuity.
  --
  -- A one-shot COMMIT strobe latches the live configuration here, read-only,
  -- so the verifier compares two hardware values and firmware supplies
  -- neither. The strobe must be one-shot: a second strobe would let an
  -- adversary reopen the gate, re-latch, and pass freshness. It is accepted
  -- once per reset; a reset clears this bank along with the lock and starts a
  -- new commit cycle, and rst_count, which sits outside the reset domain,
  -- records that reset.
  signal commit_valid   : std_logic := '0';
  signal ctrl_at_commit : std_logic_vector(31 downto 0) := (others => '0');
  signal rstc_at_commit : std_logic_vector(31 downto 0) := (others => '0');
  signal base_at_commit : word_array(0 to NREGIONS-1) := (others => (others => '0'));
  signal mask_at_commit : word_array(0 to NREGIONS-1) := (others => (others => '0'));
  signal perm_at_commit : word_array(0 to NREGIONS-1) := (others => (others => '0'));

  -- word index within the map (addr[7:2])
  function widx(a : std_logic_vector(7 downto 0)) return integer is
  begin
    return to_integer(unsigned(a(7 downto 2)));
  end function;
begin

  S_AWREADY <= awready_i;
  S_WREADY  <= wready_i;
  S_BVALID  <= bvalid_i;
  S_BRESP   <= "00";
  S_ARREADY <= arready_i;
  S_RVALID  <= rvalid_i;
  S_RDATA   <= rdata_i;
  S_RRESP   <= "00";

  ----------------------------------------------------------------------------
  -- Enforcement check: combinational allow/deny from the current region table.
  -- allow if unit disabled; else if a region matches, allow per PERM; else
  -- default-allow for unlisted regions (see the register map above).
  ----------------------------------------------------------------------------
  chk_proc : process(all)
    variable allow   : std_logic;
    variable matched : boolean;
  begin
    if ctrl(CTRL_ENABLE) = '0' then
      allow := '1';
    else
      allow   := '1';
      matched := false;
      for i in 0 to NREGIONS-1 loop
        if not matched then
          -- NAPOT match: (addr and not mask) = (base and not mask)
          if (CHK_ADDR and not region_mask(i)) =
             (region_base(i) and not region_mask(i)) then
            matched := true;
            if CHK_WE = '1' then
              allow := region_perm(i)(PERM_DMA_W);
            else
              allow := region_perm(i)(PERM_DMA_R);
            end if;
          end if;
        end if;
      end loop;
    end if;
    if CHK_VALID = '1' then
      CHK_ALLOW <= allow;
    else
      CHK_ALLOW <= '1';
    end if;
  end process;

  ----------------------------------------------------------------------------
  -- Reset counter. No reset branch: these FFs keep their value while ARESETN
  -- is low, so the count survives exactly the event it is meant to witness.
  ----------------------------------------------------------------------------
  rstcnt_proc : process(ACLK)
  begin
    if rising_edge(ACLK) then
      rst_n_q <= ARESETN;
      if ARESETN = '1' and rst_n_q = '0' then    -- reset just released
        rst_count <= rst_count + 1;
      end if;
    end if;
  end process;

  ----------------------------------------------------------------------------
  -- AXI4-Lite write channel + register file (LOCK freezes config)
  ----------------------------------------------------------------------------
  write_proc : process(ACLK)
    variable idx : integer;
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        awready_i <= '0'; wready_i <= '0'; bvalid_i <= '0';
        ctrl <= (others => '0');
        commit_valid   <= '0';
        ctrl_at_commit <= (others => '0');
        rstc_at_commit <= (others => '0');
        for i in 0 to NREGIONS-1 loop
          region_base(i) <= (others => '0');
          region_mask(i) <= (others => '0');
          region_perm(i) <= (others => '0');
          base_at_commit(i) <= (others => '0');
          mask_at_commit(i) <= (others => '0');
          perm_at_commit(i) <= (others => '0');
        end loop;
      else
        -- assert readies for one cycle when both AW and W are valid
        if awready_i = '0' and S_AWVALID = '1' and S_WVALID = '1' then
          awready_i <= '1';
          wready_i  <= '1';
        else
          awready_i <= '0';
          wready_i  <= '0';
        end if;

        -- perform the write on the accepted beat
        if awready_i = '1' and wready_i = '1' then
          idx := widx(S_AWADDR);
          -- LOCK freezes the WHOLE configuration, CTRL included, until reset.
          --
          -- CTRL must be inside the lock, not outside it. While CTRL stayed
          -- writable, a single store clearing ENABLE|LOCK disabled the gate
          -- with no reset: the adversary then reconfigured, let the external
          -- write land, restored the table and re-locked. Both config
          -- snapshots agree, the lock reads set at both ends of the window,
          -- and the reset counter never moves -- so match, freshness,
          -- immutability and continuity all pass on a device whose slot was
          -- writable inside W. That is the escape the sufficiency argument
          -- has to exclude; see tb_iopu.vhd and tb_attest_enforce.vhd.
          -- COMMIT strobe: one-shot snapshot of the live configuration.
          --
          -- Deliberately NOT gated by LOCK. Firmware locks the gate as part of
          -- committing (iopu_configure_mode writes ENABLE|LOCK together), so a
          -- strobe that required an unlocked unit could never fire in the
          -- defended configuration. Allowing it under LOCK grants no new
          -- power: it only copies live state into a read-only bank, and the
          -- one-shot condition is what stops an adversary re-latching after
          -- reopening the gate.
          if idx = 3 and S_WDATA(0) = '1' and commit_valid = '0' then
            commit_valid   <= '1';
            ctrl_at_commit <= ctrl;
            rstc_at_commit <= std_logic_vector(rst_count);
            for i in 0 to NREGIONS-1 loop
              base_at_commit(i) <= region_base(i);
              mask_at_commit(i) <= region_mask(i);
              perm_at_commit(i) <= region_perm(i);
            end loop;
          end if;

          if ctrl(CTRL_LOCK) = '0' then
            if idx = 0 then
              ctrl <= S_WDATA;
            elsif idx /= 3 then
              for i in 0 to NREGIONS-1 loop
                if idx = 4 + i*4 then region_base(i) <= S_WDATA; end if;
                if idx = 5 + i*4 then region_mask(i) <= S_WDATA; end if;
                if idx = 6 + i*4 then region_perm(i) <= S_WDATA; end if;
              end loop;
            end if;
          end if;
          bvalid_i <= '1';
        elsif bvalid_i = '1' and S_BREADY = '1' then
          bvalid_i <= '0';
        end if;
      end if;
    end if;
  end process;

  ----------------------------------------------------------------------------
  -- AXI4-Lite read channel
  ----------------------------------------------------------------------------
  read_proc : process(ACLK)
    variable idx : integer;
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        arready_i <= '0'; rvalid_i <= '0'; rdata_i <= (others => '0');
      else
        if arready_i = '0' and S_ARVALID = '1' then
          arready_i <= '1';
          idx := widx(S_ARADDR);
          if idx = 0 then
            rdata_i <= ctrl;
          elsif idx = 1 then
            rdata_i <= std_logic_vector(to_unsigned(NREGIONS, 32));
          elsif idx = 2 then
            rdata_i <= std_logic_vector(rst_count);   -- read-only
          elsif idx = 3 then
            rdata_i <= (0 => commit_valid, others => '0');
          elsif idx = 32 then
            rdata_i <= ctrl_at_commit;                -- 0x80, read-only
          elsif idx = 34 then
            rdata_i <= rstc_at_commit;                -- 0x88, read-only
          else
            rdata_i <= (others => '0');
            for i in 0 to NREGIONS-1 loop
              if idx = 4 + i*4 then rdata_i <= region_base(i); end if;
              if idx = 5 + i*4 then rdata_i <= region_mask(i); end if;
              if idx = 6 + i*4 then rdata_i <= region_perm(i); end if;
              -- the same map + 0x80: the value as it stood at the commit
              if idx = 36 + i*4 then rdata_i <= base_at_commit(i); end if;
              if idx = 37 + i*4 then rdata_i <= mask_at_commit(i); end if;
              if idx = 38 + i*4 then rdata_i <= perm_at_commit(i); end if;
            end loop;
          end if;
          rvalid_i <= '1';
        else
          arready_i <= '0';
          if rvalid_i = '1' and S_RREADY = '1' then
            rvalid_i <= '0';
          end if;
        end if;
      end if;
    end if;
  end process;

end architecture;
