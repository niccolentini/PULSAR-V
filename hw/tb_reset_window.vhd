-- Self-checking testbench for the IOPU's reset counter.
--
-- Purpose. The sufficiency argument shows that
-- match + freshness + immutability imply the property P, but only if the gate
-- cannot be silently unlocked mid-window. A reset clears the LOCK bit, so an
-- adversary who can reset the device inside the commit->attestation window
-- could unlock, reconfigure, write, restore and re-lock -- and both config
-- snapshots would still agree. The reset counter is what closes that escape.
--
-- This testbench exercises the sequence the board cannot: the prototype has
-- no non-volatile commit state, so a real reset simply restarts the firmware
-- and produces a fresh, self-consistent run. In simulation the counter is
-- held across the reset and the divergence observed directly.
--
-- Cases:
--   1. counter reads 1 after the initial reset release
--   2. LOCK genuinely freezes the region table (baseline)
--   3. a reset inside the window CLEARS the lock, so the "immutable" gate is
--      reconfigurable again -- the escape the proof must exclude
--   4. the counter DIFFERS across that window, so the escape is detectable
--   5. a window with no reset leaves the counter unchanged (no false positive)

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity tb_reset_window is
end entity;

architecture sim of tb_reset_window is
  signal ACLK    : std_logic := '0';
  signal ARESETN : std_logic := '0';

  signal AWADDR  : std_logic_vector(7 downto 0)  := (others=>'0');
  signal AWVALID : std_logic := '0';
  signal AWREADY : std_logic;
  signal WDATA   : std_logic_vector(31 downto 0) := (others=>'0');
  signal WSTRB   : std_logic_vector(3 downto 0)  := "1111";
  signal WVALID  : std_logic := '0';
  signal WREADY  : std_logic;
  signal BRESP   : std_logic_vector(1 downto 0);
  signal BVALID  : std_logic;
  signal BREADY  : std_logic := '0';
  signal ARADDR  : std_logic_vector(7 downto 0)  := (others=>'0');
  signal ARVALID : std_logic := '0';
  signal ARREADY : std_logic;
  signal RDATA   : std_logic_vector(31 downto 0);
  signal RRESP   : std_logic_vector(1 downto 0);
  signal RVALID  : std_logic;
  signal RREADY  : std_logic := '0';

  signal CHK_VALID : std_logic := '0';
  signal CHK_ADDR  : std_logic_vector(31 downto 0) := (others=>'0');
  signal CHK_WE    : std_logic := '0';
  signal CHK_ALLOW : std_logic;

  constant T : time := 10 ns;
  signal errors : integer := 0;

  constant OFF_CTRL : std_logic_vector(7 downto 0) := x"00";
  constant OFF_RSTC : std_logic_vector(7 downto 0) := x"08";
  constant OFF_R0B  : std_logic_vector(7 downto 0) := x"10";
  constant OFF_R0M  : std_logic_vector(7 downto 0) := x"14";
  constant OFF_R0P  : std_logic_vector(7 downto 0) := x"18";
begin
  dut : entity work.iopu
    generic map (NREGIONS => 4)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      S_AWADDR=>AWADDR, S_AWVALID=>AWVALID, S_AWREADY=>AWREADY,
      S_WDATA=>WDATA, S_WSTRB=>WSTRB, S_WVALID=>WVALID, S_WREADY=>WREADY,
      S_BRESP=>BRESP, S_BVALID=>BVALID, S_BREADY=>BREADY,
      S_ARADDR=>ARADDR, S_ARVALID=>ARVALID, S_ARREADY=>ARREADY,
      S_RDATA=>RDATA, S_RRESP=>RRESP, S_RVALID=>RVALID, S_RREADY=>RREADY,
      CHK_VALID=>CHK_VALID, CHK_ADDR=>CHK_ADDR, CHK_WE=>CHK_WE, CHK_ALLOW=>CHK_ALLOW
    );

  ACLK <= not ACLK after T/2;

  stim : process
    procedure axi_write(addr : std_logic_vector(7 downto 0);
                        data : std_logic_vector(31 downto 0)) is
    begin
      AWADDR <= addr; WDATA <= data; AWVALID <= '1'; WVALID <= '1';
      loop
        wait until rising_edge(ACLK);
        exit when AWREADY = '1' and WREADY = '1';
      end loop;
      AWVALID <= '0'; WVALID <= '0'; BREADY <= '1';
      loop
        wait until rising_edge(ACLK);
        exit when BVALID = '1';
      end loop;
      BREADY <= '0';
    end procedure;

    procedure axi_read(addr : std_logic_vector(7 downto 0);
                       result : out std_logic_vector(31 downto 0)) is
    begin
      ARADDR <= addr; ARVALID <= '1'; RREADY <= '1';
      loop
        wait until rising_edge(ACLK);
        exit when RVALID = '1';
      end loop;
      result := RDATA;
      ARVALID <= '0'; RREADY <= '0';
      wait until rising_edge(ACLK);
    end procedure;

    procedure expect_eq(got, want : std_logic_vector(31 downto 0); msg : string) is
    begin
      if got /= want then
        report "FAIL: " & msg & " (got " & integer'image(to_integer(unsigned(got))) &
               ", expected " & integer'image(to_integer(unsigned(want))) & ")"
               severity error;
        errors <= errors + 1;
      else
        report "ok  : " & msg severity note;
      end if;
    end procedure;

    procedure expect_ne(got, other : std_logic_vector(31 downto 0); msg : string) is
    begin
      if got = other then
        report "FAIL: " & msg & " (both " &
               integer'image(to_integer(unsigned(got))) & ")" severity error;
        errors <= errors + 1;
      else
        report "ok  : " & msg severity note;
      end if;
    end procedure;

    -- pulse ARESETN low, as a reset controller would
    procedure pulse_reset is
    begin
      wait until rising_edge(ACLK);
      ARESETN <= '0';
      for i in 0 to 3 loop wait until rising_edge(ACLK); end loop;
      ARESETN <= '1';
      for i in 0 to 3 loop wait until rising_edge(ACLK); end loop;
    end procedure;

    variable rd        : std_logic_vector(31 downto 0);
    variable at_commit : std_logic_vector(31 downto 0);
    variable at_attest : std_logic_vector(31 downto 0);
  begin
    -- ---- initial reset release ------------------------------------------
    ARESETN <= '0';
    for i in 0 to 3 loop wait until rising_edge(ACLK); end loop;
    ARESETN <= '1';
    for i in 0 to 3 loop wait until rising_edge(ACLK); end loop;

    axi_read(OFF_RSTC, rd);
    expect_eq(rd, x"00000001", "reset counter is 1 after first release");

    -- ---- COMMIT: protect the slot, lock the unit ------------------------
    axi_write(OFF_R0B, x"C0000000");
    axi_write(OFF_R0M, x"00000FFF");    -- NAPOT: 4 KiB
    axi_write(OFF_R0P, x"00000001");    -- dma_r only, NOT dma_w
    axi_write(OFF_CTRL, x"00000003");   -- ENABLE | LOCK

    axi_read(OFF_RSTC, at_commit);      -- sampled at T_c, goes in the report

    -- baseline: LOCK really does freeze the table
    axi_write(OFF_R0P, x"00000003");    -- try to grant dma_w -- must be ignored
    axi_read(OFF_R0P, rd);
    expect_eq(rd, x"00000001", "LOCK freezes region perms while held");

    -- ---- the escape: reset inside the window ----------------------------
    pulse_reset;

    -- the lock is gone, so the "immutable" gate can be reprogrammed
    axi_write(OFF_R0B, x"C0000000");
    axi_write(OFF_R0M, x"00000FFF");
    axi_write(OFF_R0P, x"00000003");    -- now grant dma_w
    axi_write(OFF_CTRL, x"00000003");   -- and re-lock, hiding the change
    axi_read(OFF_R0P, rd);
    expect_eq(rd, x"00000003",
              "reset cleared LOCK: gate reconfigurable mid-window (the escape)");

    -- ---- ATTESTATION: the counter is what reveals it --------------------
    axi_read(OFF_RSTC, at_attest);
    expect_ne(at_attest, at_commit,
              "reset counter differs across the window (escape is detectable)");
    expect_eq(at_attest, x"00000002", "counter incremented exactly once");

    -- ---- no false positive: a quiet window leaves it unchanged ----------
    axi_read(OFF_RSTC, at_commit);
    axi_write(OFF_CTRL, x"00000003");
    axi_read(OFF_RSTC, at_attest);
    expect_eq(at_attest, at_commit, "reset-free window leaves the counter equal");

    if errors = 0 then
      report "tb_reset_window: ALL CHECKS PASSED" severity note;
    else
      report "tb_reset_window: " & integer'image(errors) & " FAILURES" severity failure;
    end if;
    wait;
  end process;
end architecture;
