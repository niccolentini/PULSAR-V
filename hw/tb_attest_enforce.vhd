-- ATTESTED-STATE == ENFORCED-STATE equivalence test.
--
-- Checks that the attested registers are the same state consumed by
-- enforcement, not a shadow register bank. PULSAR-V appraises the
-- DMA-mediation unit's live effective policy, which is only meaningful if the
-- registers the firmware reads back for `iopmp_config_digest` are exactly the
-- registers that decide whether a DMA write is allowed. A design that attested
-- a shadow copy would produce valid-looking evidence about state that does
-- not gate anything.
--
-- Method: for each configuration, (1) program the IOPU over AXI-Lite, (2) read
-- every register back over AXI-Lite -- byte for byte the path
-- firmware/iopu.c's iopu_measure() uses -- (3) independently predict the
-- access decision from ONLY those read-back values using the documented
-- semantics of the IOPU register map, and (4) compare against the unit's actual
-- CHK_ALLOW enforcement output. Any divergence between attested and enforced
-- state fails the test.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use std.env.all;

entity tb_attest_enforce is
end entity;

architecture sim of tb_attest_enforce is
  constant T : time := 10 ns;
  constant NREG : natural := 4;

  signal ACLK : std_logic := '0';
  signal ARESETN : std_logic := '0';

  signal awaddr, araddr : std_logic_vector(7 downto 0) := (others=>'0');
  signal awvalid, awready, wvalid, wready, bvalid, bready : std_logic := '0';
  signal arvalid, arready, rvalid, rready : std_logic := '0';
  signal wdata, rdata : std_logic_vector(31 downto 0) := (others=>'0');

  signal chk_addr : std_logic_vector(31 downto 0) := (others=>'0');
  signal chk_we, chk_valid : std_logic := '0';
  signal chk_allow : std_logic;

  signal errors : integer := 0;

  -- the attested snapshot: what a verifier would receive, read back over the
  -- same MMIO path the firmware uses
  type word_arr is array (natural range <>) of std_logic_vector(31 downto 0);
  signal att_ctrl : std_logic_vector(31 downto 0) := (others=>'0');
  signal att_base, att_mask, att_perm : word_arr(0 to NREG-1)
       := (others => (others=>'0'));

  constant SLOT : std_logic_vector(31 downto 0) := x"C0000000";
  constant NAPOT_4K : std_logic_vector(31 downto 0) := x"00000FFF";
  constant OTHER : std_logic_vector(31 downto 0) := x"A0000000";
begin
  ACLK <= not ACLK after T/2;

  dut : entity work.iopu
    generic map (NREGIONS => NREG)
    port map (
      ACLK => ACLK, ARESETN => ARESETN,
      S_AWADDR => awaddr, S_AWVALID => awvalid, S_AWREADY => awready,
      S_WDATA => wdata, S_WSTRB => "1111", S_WVALID => wvalid, S_WREADY => wready,
      S_BRESP => open, S_BVALID => bvalid, S_BREADY => bready,
      S_ARADDR => araddr, S_ARVALID => arvalid, S_ARREADY => arready,
      S_RDATA => rdata, S_RRESP => open, S_RVALID => rvalid, S_RREADY => rready,
      CHK_VALID => chk_valid, CHK_ADDR => chk_addr, CHK_WE => chk_we,
      CHK_ALLOW => chk_allow
    );

  stim : process
    procedure axil_write(a : std_logic_vector(7 downto 0);
                         d : std_logic_vector(31 downto 0)) is
    begin
      wait until rising_edge(ACLK);
      awaddr <= a; wdata <= d; awvalid <= '1'; wvalid <= '1';
      wait until rising_edge(ACLK) and awready = '1' and wready = '1';
      awvalid <= '0'; wvalid <= '0'; bready <= '1';
      wait until rising_edge(ACLK) and bvalid = '1';
      bready <= '0';
    end procedure;

    -- the attestation read path
    procedure axil_read(a : std_logic_vector(7 downto 0);
                        variable d : out std_logic_vector(31 downto 0)) is
    begin
      wait until rising_edge(ACLK);
      araddr <= a; arvalid <= '1';
      wait until rising_edge(ACLK) and arready = '1';
      arvalid <= '0';
      rready <= '1';                     -- only after AR handshake
      wait until rising_edge(ACLK) and rvalid = '1';
      d := rdata;
      rready <= '0';
    end procedure;

    -- capture the whole register file exactly as iopu_measure() would
    procedure attest is
      variable v : std_logic_vector(31 downto 0);
    begin
      axil_read(x"00", v); att_ctrl <= v;
      for i in 0 to NREG-1 loop
        axil_read(std_logic_vector(to_unsigned(16#10# + i*16 + 0, 8)), v);
        att_base(i) <= v;
        axil_read(std_logic_vector(to_unsigned(16#10# + i*16 + 4, 8)), v);
        att_mask(i) <= v;
        axil_read(std_logic_vector(to_unsigned(16#10# + i*16 + 8, 8)), v);
        att_perm(i) <= v;
      end loop;
      wait until rising_edge(ACLK);
    end procedure;

    -- decision predicted from the ATTESTED snapshot alone
    impure function predict(a : std_logic_vector(31 downto 0);
                            we : std_logic) return std_logic is
    begin
      if att_ctrl(0) = '0' then
        return '1';                                   -- unit disabled: allow
      end if;
      for i in 0 to NREG-1 loop
        if (a and not att_mask(i)) = (att_base(i) and not att_mask(i)) then
          if we = '1' then return att_perm(i)(1); else return att_perm(i)(0); end if;
        end if;
      end loop;
      return '1';                                     -- unlisted: default-allow
    end function;

    -- drive the enforcement port and sample the unit's real decision
    procedure enforce(a : std_logic_vector(31 downto 0); we : std_logic;
                      variable got : out std_logic) is
    begin
      wait until rising_edge(ACLK);
      chk_addr <= a; chk_we <= we; chk_valid <= '1';
      wait for T;                                     -- combinational settle
      got := chk_allow;
      wait until rising_edge(ACLK);
      chk_valid <= '0';
    end procedure;

    procedure check(cond : boolean; msg : string) is
    begin
      if not cond then
        report "FAIL: " & msg severity error; errors <= errors + 1;
      else
        report "PASS: " & msg severity note;
      end if;
    end procedure;

    -- the core assertion: enforcement agrees with the attested snapshot
    procedure equiv(a : std_logic_vector(31 downto 0); we : std_logic;
                    tag : string) is
      variable got : std_logic;
      variable exp : std_logic;
    begin
      exp := predict(a, we);
      enforce(a, we, got);
      check(got = exp,
            tag & ": attested snapshot predicts allow=" & std_logic'image(exp)
            & ", enforcement gave " & std_logic'image(got));
    end procedure;

    variable v : std_logic_vector(31 downto 0);
  begin
    ARESETN <= '0';
    wait for 30 ns;
    wait until rising_edge(ACLK);
    ARESETN <= '1';
    wait until rising_edge(ACLK);

    ----------------------------------------------------------------------
    report "--- case 1: unit disabled ---" severity note;
    attest;
    equiv(SLOT, '1', "disabled/slot-write");
    equiv(OTHER, '1', "disabled/other-write");

    ----------------------------------------------------------------------
    report "--- case 2: slot region read-only to DMA, enabled ---" severity note;
    axil_write(x"10", SLOT);
    axil_write(x"14", NAPOT_4K);
    axil_write(x"18", x"00000001");            -- R only
    axil_write(x"00", x"00000001");            -- ENABLE
    attest;
    equiv(SLOT, '1', "ro/slot-write");
    equiv(SLOT, '0', "ro/slot-read");
    equiv(std_logic_vector(unsigned(SLOT)+16#FFC#), '1', "ro/slot-top-write");
    equiv(OTHER, '1', "ro/outside-write");

    ----------------------------------------------------------------------
    report "--- case 3: same region widened to DMA-writable ---" severity note;
    axil_write(x"18", x"00000003");            -- R+W
    attest;
    equiv(SLOT, '1', "rw/slot-write");
    equiv(SLOT, '0', "rw/slot-read");

    ----------------------------------------------------------------------
    report "--- case 4: LOCK must freeze BOTH attested and enforced state ---"
      severity note;
    axil_write(x"18", x"00000001");            -- back to R only
    axil_write(x"00", x"00000003");            -- ENABLE | LOCK
    attest;
    equiv(SLOT, '1', "locked/slot-write");
    -- an attacker now tries to widen the region post-lock
    axil_write(x"18", x"00000003");
    axil_read(x"18", v);
    check(v = x"00000001",
          "locked: attested PERM unchanged after post-lock write attempt");
    attest;
    equiv(SLOT, '1', "locked/slot-write-after-reopen-attempt");
    -- and the attacker tries to move the region base out of the way
    axil_write(x"10", OTHER);
    axil_read(x"10", v);
    check(v = SLOT, "locked: attested BASE unchanged after post-lock write");
    attest;
    equiv(SLOT, '1', "locked/slot-write-after-rebase-attempt");

    -- Finally the attacker stops fighting the region table and simply turns
    -- the unit off. NOTE: equiv() cannot catch this on its own -- with ENABLE
    -- clear the attested snapshot predicts allow and enforcement also allows,
    -- so attested==enforced still holds. What must be asserted is that the
    -- write is REFUSED, i.e. that LOCK covers CTRL as well as the regions.
    axil_write(x"00", x"00000000");            -- clear ENABLE and LOCK
    axil_read(x"00", v);
    check(v = x"00000003",
          "locked: attested CTRL unchanged after post-lock write attempt");
    attest;
    equiv(SLOT, '1', "locked/slot-write-after-disable-attempt");

    ----------------------------------------------------------------------
    report "--- case 5: NREGIONS reported to the verifier is the real count ---"
      severity note;
    axil_read(x"04", v);
    check(to_integer(unsigned(v)) = NREG,
          "attested NREGIONS matches the synthesised region count");

    wait for 20 ns;
    if errors = 0 then
      report "ALL ATTESTED==ENFORCED EQUIVALENCE TESTS PASSED" severity note;
    else
      report integer'image(errors) & " EQUIVALENCE TEST(S) FAILED" severity error;
    end if;
    std.env.stop;
  end process;

end architecture;
