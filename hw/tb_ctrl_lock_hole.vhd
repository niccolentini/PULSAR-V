-- Regression: LOCK must cover CTRL, not just the region table.
--
-- Replays the full escape the sufficiency argument has to exclude. An
-- adversary with access to the IOPU config port -- M-mode code on the attested
-- core, per the threat model -- tries to open the gate inside the
-- commit->attestation window and close it again, WITHOUT ever resetting the
-- device, so the reset counter cannot witness it.
--
-- Why this is a separate testbench:
--   * tb_iopu checks that LOCK freezes the region table.
--   * tb_attest_enforce checks attested == enforced. It cannot catch this on
--     its own: with ENABLE clear the attested snapshot predicts allow and
--     enforcement also allows, so the equivalence still holds while the gate
--     is open.
--
-- If LOCK did not cover CTRL, this testbench would fail at "attack step 2"
-- with the gate disabled and all four evidence checks still passing, i.e. a
-- verifier ACCEPT on a device whose committed slot was writable inside W.
--
-- PASS = the attack is refused at every step.
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity tb_ctrl_lock_hole is
end entity;

architecture sim of tb_ctrl_lock_hole is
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
  constant T : time := 10 ns;
  constant SLOT : std_logic_vector(31 downto 0) := x"C0000000";
  signal errors : integer := 0;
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
      CHK_VALID=>CHK_VALID, CHK_ADDR=>CHK_ADDR, CHK_WE=>CHK_WE, CHK_ALLOW=>CHK_ALLOW);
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

    procedure probe(a : std_logic_vector(31 downto 0); we : std_logic;
                    result : out std_logic) is
    begin
      wait until rising_edge(ACLK);
      CHK_ADDR <= a; CHK_WE <= we; CHK_VALID <= '1';
      wait for T;
      result := CHK_ALLOW;
      wait until rising_edge(ACLK);
      CHK_VALID <= '0';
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

    variable ctrl_c, perm_c, rstc_c : std_logic_vector(31 downto 0);
    variable ctrl_a, perm_a, rstc_a : std_logic_vector(31 downto 0);
    variable v : std_logic_vector(31 downto 0);
    variable allow : std_logic;
  begin
    ARESETN <= '0';
    for i in 0 to 3 loop wait until rising_edge(ACLK); end loop;
    ARESETN <= '1';
    for i in 0 to 3 loop wait until rising_edge(ACLK); end loop;

    report "=== T_c: commit. slot DMA-read-only, unit ENABLEd and LOCKed ===";
    axi_write(x"10", SLOT);
    axi_write(x"14", x"00000FFF");
    axi_write(x"18", x"00000001");     -- DMA read only, NO write
    axi_write(x"00", x"00000003");     -- ENABLE | LOCK

    axi_read(x"00", ctrl_c); axi_read(x"18", perm_c); axi_read(x"08", rstc_c);
    probe(SLOT, '1', allow);
    check(allow = '0', "at T_c the external master cannot write the slot");

    report "=== attack step 1: rewrite the region table under LOCK ===";
    axi_write(x"18", x"00000003");
    axi_read(x"18", v);
    check(v = x"00000001", "LOCK refuses a region-table write");

    report "=== attack step 2: disable the gate via CTRL, with no reset ===";
    axi_write(x"00", x"00000000");     -- try to clear ENABLE and LOCK
    axi_read(x"00", v);
    check(v = x"00000003", "LOCK refuses a CTRL write (ENABLE and LOCK survive)");
    probe(SLOT, '1', allow);
    check(allow = '0', "slot still protected after the CTRL write attempt");

    report "=== attack step 3: retry the table now that CTRL was attacked ===";
    axi_write(x"18", x"00000003");
    axi_read(x"18", v);
    check(v = x"00000001", "region table still frozen");
    probe(SLOT, '1', allow);
    check(allow = '0', "the corrupting write is refused for the whole window");

    report "=== T_a: attestation. snapshot the gate again ===";
    axi_read(x"00", ctrl_a); axi_read(x"18", perm_a); axi_read(x"08", rstc_a);

    -- The four checks of the sufficiency argument. These pass in BOTH the
    -- vulnerable and the fixed RTL -- which is the whole point: the evidence
    -- cannot distinguish the two, so the property has to be carried by the
    -- hardware lock. Asserted here so the transcript shows what the verifier
    -- would have concluded.
    check(ctrl_c = ctrl_a and perm_c = perm_a,
          "(1) match + (2) freshness: commit and attest snapshots are identical");
    check(ctrl_a(1) = '1', "(3) immutability: LOCK set at T_a");
    check(rstc_c = rstc_a, "(4) continuity: no reset inside the window");

    report "=== verdict ===";
    if errors = 0 then
      report "tb_ctrl_lock_hole: ALL CHECKS PASSED -- the escape is refused, "
           & "so a verifier ACCEPT is sound" severity note;
    else
      report "tb_ctrl_lock_hole: " & integer'image(errors) &
             " FAILURE(S) -- the gate was reconfigurable inside W while all "
           & "four evidence checks still passed" severity failure;
    end if;
    wait;
  end process;
end architecture;
