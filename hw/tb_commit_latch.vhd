-- The gate witnesses its own history: hardware-latched commit snapshot.
--
-- cfg@T_a and rst@T_a are read live from the unit, but cfg@T_c cannot be
-- re-derived at attestation time. If firmware reported it, a forged cfg@T_c
-- would pass freshness and a forged rst@T_c would pass continuity.
--
-- The gate therefore records its own state. A one-shot COMMIT strobe latches
-- CTRL, RSTCOUNT and the whole region table into a read-only shadow bank,
-- addressed as the live register + 0x80. The verifier compares two hardware
-- values, one latched and one live, and firmware supplies neither.
--
-- The strobe must be one-shot: if it could fire twice, an adversary would
-- reopen the gate, re-latch, and freshness would pass. It is accepted once per
-- reset. A reset clears the latch along with the lock and begins a new commit
-- cycle; RSTCOUNT, which is outside the reset domain, records that reset, so
-- the continuity check still fails.
--
-- Register map added by this feature:
--   0x0C COMMIT      W: bit0 latches the snapshot (one-shot until reset)
--                    R: bit0 = snapshot valid
--   0x80 CTRL@commit      RO
--   0x88 RSTCOUNT@commit  RO
--   0x90+i*0x10 : BASE, MASK, PERM @commit  RO
--
-- PASS = the snapshot tracks the commit, and cannot be rewritten afterwards.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity tb_commit_latch is
end entity;

architecture sim of tb_commit_latch is
  signal ACLK    : std_logic := '0';
  signal ARESETN : std_logic := '0';
  signal AWADDR  : std_logic_vector(7 downto 0)  := (others=>'0');
  signal AWVALID : std_logic := '0';
  signal AWREADY : std_logic;
  signal WDATA   : std_logic_vector(31 downto 0) := (others=>'0');
  signal WVALID  : std_logic := '0';
  signal WREADY  : std_logic;
  signal BVALID  : std_logic;
  signal BREADY  : std_logic := '0';
  signal ARADDR  : std_logic_vector(7 downto 0)  := (others=>'0');
  signal ARVALID : std_logic := '0';
  signal ARREADY : std_logic;
  signal RDATA   : std_logic_vector(31 downto 0);
  signal RVALID  : std_logic;
  signal RREADY  : std_logic := '0';
  signal CHK_VALID : std_logic := '0';
  signal CHK_ADDR  : std_logic_vector(31 downto 0) := (others=>'0');
  signal CHK_WE    : std_logic := '0';
  signal CHK_ALLOW : std_logic;

  constant T    : time := 10 ns;
  constant SLOT : std_logic_vector(31 downto 0) := x"C0000000";
  signal errors : integer := 0;

  constant OFF_CTRL   : std_logic_vector(7 downto 0) := x"00";
  constant OFF_RSTC   : std_logic_vector(7 downto 0) := x"08";
  constant OFF_COMMIT : std_logic_vector(7 downto 0) := x"0C";
  constant OFF_R0B    : std_logic_vector(7 downto 0) := x"10";
  constant OFF_R0M    : std_logic_vector(7 downto 0) := x"14";
  constant OFF_R0P    : std_logic_vector(7 downto 0) := x"18";
  -- shadow bank = live address + 0x80
  constant OFF_CTRL_C : std_logic_vector(7 downto 0) := x"80";
  constant OFF_RSTC_C : std_logic_vector(7 downto 0) := x"88";
  constant OFF_R0B_C  : std_logic_vector(7 downto 0) := x"90";
  constant OFF_R0M_C  : std_logic_vector(7 downto 0) := x"94";
  constant OFF_R0P_C  : std_logic_vector(7 downto 0) := x"98";
begin
  dut : entity work.iopu
    generic map (NREGIONS => 4)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      S_AWADDR=>AWADDR, S_AWVALID=>AWVALID, S_AWREADY=>AWREADY,
      S_WDATA=>WDATA, S_WSTRB=>"1111", S_WVALID=>WVALID, S_WREADY=>WREADY,
      S_BRESP=>open, S_BVALID=>BVALID, S_BREADY=>BREADY,
      S_ARADDR=>ARADDR, S_ARVALID=>ARVALID, S_ARREADY=>ARREADY,
      S_RDATA=>RDATA, S_RRESP=>open, S_RVALID=>RVALID, S_RREADY=>RREADY,
      CHK_VALID=>CHK_VALID, CHK_ADDR=>CHK_ADDR, CHK_WE=>CHK_WE,
      CHK_ALLOW=>CHK_ALLOW);

  ACLK <= not ACLK after T/2;

  stim : process
    procedure axi_write(a : std_logic_vector(7 downto 0);
                        d : std_logic_vector(31 downto 0)) is
    begin
      AWADDR <= a; WDATA <= d; AWVALID <= '1'; WVALID <= '1';
      loop wait until rising_edge(ACLK); exit when AWREADY='1' and WREADY='1'; end loop;
      AWVALID <= '0'; WVALID <= '0'; BREADY <= '1';
      loop wait until rising_edge(ACLK); exit when BVALID='1'; end loop;
      BREADY <= '0';
    end procedure;

    procedure axi_read(a : std_logic_vector(7 downto 0);
                       result : out std_logic_vector(31 downto 0)) is
    begin
      ARADDR <= a; ARVALID <= '1'; RREADY <= '1';
      loop wait until rising_edge(ACLK); exit when RVALID='1'; end loop;
      result := RDATA; ARVALID <= '0'; RREADY <= '0';
      wait until rising_edge(ACLK);
    end procedure;

    procedure check(cond : boolean; msg : string) is
    begin
      if cond then
        report "ok  : " & msg severity note;
      else
        report "FAIL: " & msg severity error;
        errors <= errors + 1;
      end if;
    end procedure;

    procedure pulse_reset is
    begin
      wait until rising_edge(ACLK);
      ARESETN <= '0';
      for i in 0 to 3 loop wait until rising_edge(ACLK); end loop;
      ARESETN <= '1';
      for i in 0 to 3 loop wait until rising_edge(ACLK); end loop;
    end procedure;

    variable v, live_rst : std_logic_vector(31 downto 0);
  begin
    ARESETN <= '0';
    for i in 0 to 3 loop wait until rising_edge(ACLK); end loop;
    ARESETN <= '1';
    for i in 0 to 3 loop wait until rising_edge(ACLK); end loop;

    report "=== before the commit: no snapshot exists ===";
    axi_read(OFF_COMMIT, v);
    check(v(0) = '0', "COMMIT reads invalid before any strobe");
    axi_read(OFF_R0P_C, v);
    check(v = x"00000000", "shadow PERM is zero before any strobe");

    report "=== T_c: configure the slot read-only, then strobe COMMIT ===";
    axi_write(OFF_R0B, SLOT);
    axi_write(OFF_R0M, x"00000FFF");
    axi_write(OFF_R0P, x"00000001");    -- DMA read only
    axi_write(OFF_CTRL, x"00000001");   -- ENABLE, not yet locked
    axi_read(OFF_RSTC, live_rst);
    axi_write(OFF_COMMIT, x"00000001"); -- latch

    axi_read(OFF_COMMIT, v);
    check(v(0) = '1', "COMMIT reads valid after the strobe");
    axi_read(OFF_CTRL_C, v);
    check(v = x"00000001", "CTRL@commit latched the live CTRL");
    axi_read(OFF_R0B_C, v);
    check(v = SLOT, "BASE@commit latched the live BASE");
    axi_read(OFF_R0M_C, v);
    check(v = x"00000FFF", "MASK@commit latched the live MASK");
    axi_read(OFF_R0P_C, v);
    check(v = x"00000001", "PERM@commit latched the live PERM (read-only)");
    axi_read(OFF_RSTC_C, v);
    check(v = live_rst, "RSTCOUNT@commit latched the live reset count");

    report "=== the attack: reopen the gate inside W, then re-strobe ===";
    axi_write(OFF_R0P, x"00000003");    -- grant dma_w; unit is unlocked so this lands
    axi_read(OFF_R0P, v);
    check(v = x"00000003", "the live region really was reopened");
    axi_write(OFF_COMMIT, x"00000001"); -- try to re-latch and hide it

    axi_read(OFF_R0P_C, v);
    check(v = x"00000001",
          "COMMIT is one-shot: the snapshot still shows the read-only commit");

    report "=== T_a: what the verifier would see ===";
    axi_read(OFF_R0P, v);
    check(v = x"00000003", "live PERM shows the reopened gate");
    check(v /= x"00000001", "live differs from commit, so freshness fires");

    report "=== a reset starts a new commit cycle, and is witnessed ===";
    pulse_reset;
    axi_read(OFF_COMMIT, v);
    check(v(0) = '0', "reset clears the snapshot, so a new commit is required");
    axi_read(OFF_RSTC, v);
    check(v /= live_rst, "RSTCOUNT moved, so continuity still catches the reset");

    report "=== verdict ===";
    if errors = 0 then
      report "tb_commit_latch: ALL CHECKS PASSED -- the gate records its own "
           & "commit, and firmware cannot rewrite it" severity note;
    else
      report "tb_commit_latch: " & integer'image(errors) &
             " FAILURE(S) -- the commit snapshot is not trustworthy"
             severity failure;
    end if;
    wait;
  end process;
end architecture;
