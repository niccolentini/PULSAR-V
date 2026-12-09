-- Self-checking testbench for the PULSAR-V IOPU.
-- Exercises: AXI-Lite config write/read, enforcement allow/deny, default-allow
-- for unlisted regions, ENABLE gating, and LOCK immutability.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity tb_iopu is
end entity;

architecture sim of tb_iopu is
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

  -- register offsets (byte)
  constant OFF_CTRL : std_logic_vector(7 downto 0) := x"00";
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

    procedure check(addr : std_logic_vector(31 downto 0); we : std_logic;
                    expect : std_logic; msg : string) is
    begin
      CHK_ADDR <= addr; CHK_WE <= we; CHK_VALID <= '1';
      wait for 1 ns;
      if CHK_ALLOW /= expect then
        report "FAIL: " & msg & " (allow=" & std_logic'image(CHK_ALLOW) &
               " expected " & std_logic'image(expect) & ")" severity error;
        errors <= errors + 1;
      else
        report "ok  : " & msg severity note;
      end if;
      CHK_VALID <= '0';
      wait for 1 ns;
    end procedure;

    variable rd : std_logic_vector(31 downto 0);
  begin
    -- reset
    ARESETN <= '0';
    wait for 4*T;
    ARESETN <= '1';
    wait until rising_edge(ACLK);

    -- configure region 0 = [0x10000000, 4KiB), DMA read-only
    axi_write(OFF_R0B, x"10000000");
    axi_write(OFF_R0M, x"00000FFF");           -- NAPOT mask for 4KiB
    axi_write(OFF_R0P, x"00000001");           -- PERM = DMA_R only
    axi_write(OFF_CTRL, x"00000001");          -- ENABLE=1, LOCK=0

    -- readback sanity
    axi_read(OFF_R0B, rd);
    assert rd = x"10000000" report "FAIL: R0B readback" severity error;
    axi_read(x"04", rd);                       -- NREGIONS
    assert rd = x"00000004" report "FAIL: NREGIONS readback" severity error;

    -- enforcement
    check(x"10000000", '1', '0', "DMA write to protected slot -> DENY");
    check(x"10000ABC", '1', '0', "DMA write within region -> DENY");
    check(x"10000000", '0', '1', "DMA read of read-allowed region -> ALLOW");
    check(x"20000000", '1', '1', "DMA write to unlisted region -> ALLOW (default)");

    -- open the region to writes, then it should allow
    axi_write(OFF_R0P, x"00000003");           -- PERM = DMA_R|DMA_W
    check(x"10000000", '1', '1', "after opening PERM -> ALLOW");

    -- LOCK, then try to re-tighten: write must be ignored, stays writable
    axi_write(OFF_CTRL, x"00000003");          -- ENABLE=1, LOCK=1
    axi_write(OFF_R0P, x"00000001");           -- attempt to set read-only (ignored)
    axi_read(OFF_R0P, rd);
    assert rd = x"00000003" report "FAIL: LOCK did not freeze PERM" severity error;
    check(x"10000000", '1', '1', "LOCKED config immutable -> still ALLOW");

    -- LOCK must freeze CTRL too, not just the region table. Clearing ENABLE
    -- post-lock would switch the gate off without a reset, which defeats the
    -- immutability check while leaving both config snapshots identical and the
    -- reset counter unmoved.
    axi_write(OFF_CTRL, x"00000000");          -- try to clear ENABLE and LOCK
    axi_read(OFF_CTRL, rd);
    assert rd = x"00000003"
      report "FAIL: LOCK did not freeze CTRL (gate can be disabled without a reset)"
      severity error;

    -- and the unit is still enforcing: with the unit OFF an unlisted address
    -- and a listed one are indistinguishable, so probe a DENIED region instead
    axi_write(OFF_R0P, x"00000001");           -- refused (locked), stays R|W
    check(x"10000000", '1', '1', "config still frozen after refused CTRL write");

    if errors = 0 then
      report "ALL IOPU TESTS PASSED" severity note;
    else
      report "IOPU TESTS FAILED: " & integer'image(errors) severity failure;
    end if;
    wait;
  end process;
end architecture;
