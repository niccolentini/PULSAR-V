-- End-to-end functional attack/defense TB, in pure VHDL (ghdl), for the SoC
-- building blocks that will sit on the DMA path: axi_dma_stub (attacker) ->
-- iopu_axi_guard (enforcement) -> slot_dpram (the target), with iopu holding
-- the region table. This is the real attack/defense behavior (not just
-- connectivity) for the new stub components, independent of the CV32E40S
-- core (which ghdl cannot simulate, being SystemVerilog) -- the CPU's role
-- here (configuring IOPU + DMA over AXI-Lite) is played directly by the TB,
-- exactly as tb_iopu_guard.vhd already does for the guard alone.
--
-- Scenario 1 (defended): IOPU region covers the slot, DMA_WRITE_ALLOWED=0.
--   axi_dma_stub attacks -> guard DECERRs -> slot_dpram unchanged (reads 0).
-- Scenario 2 (open): same region, DMA_WRITE_ALLOWED=1.
--   axi_dma_stub attacks -> guard allows -> slot_dpram reads back the
--   corrupting pattern at every attacked word.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use std.env.all;

entity tb_dma_attack is
end entity;

architecture sim of tb_dma_attack is
  constant T : time := 10 ns;
  signal ACLK : std_logic := '0';
  signal ARESETN : std_logic := '0';
  signal errors : integer := 0;

  -- IOPU AXI-Lite config port (TB plays the CPU)
  signal c_awaddr : std_logic_vector(7 downto 0) := (others=>'0');
  signal c_awvalid, c_awready : std_logic := '0';
  signal c_wdata : std_logic_vector(31 downto 0) := (others=>'0');
  signal c_wvalid, c_wready : std_logic := '0';
  signal c_bvalid : std_logic; signal c_bready : std_logic := '0';
  signal c_araddr : std_logic_vector(7 downto 0) := (others=>'0');
  signal c_arvalid, c_arready : std_logic := '0';
  signal c_rdata : std_logic_vector(31 downto 0);
  signal c_rvalid : std_logic; signal c_rready : std_logic := '0';

  -- axi_dma_stub AXI-Lite control port (TB plays the CPU)
  signal d_awaddr : std_logic_vector(7 downto 0) := (others=>'0');
  signal d_awvalid, d_awready : std_logic := '0';
  signal d_wdata : std_logic_vector(31 downto 0) := (others=>'0');
  signal d_wvalid, d_wready : std_logic := '0';
  signal d_bvalid : std_logic; signal d_bready : std_logic := '0';
  signal d_araddr : std_logic_vector(7 downto 0) := (others=>'0');
  signal d_arvalid, d_arready : std_logic := '0';
  signal d_rdata : std_logic_vector(31 downto 0);
  signal d_rvalid : std_logic; signal d_rready : std_logic := '0';

  -- IOPU check port <-> guard
  signal chk_addr : std_logic_vector(31 downto 0);
  signal chk_we, chk_valid, chk_allow : std_logic;

  -- axi_dma_stub M port -> guard M port
  signal m_awaddr : std_logic_vector(31 downto 0);
  signal m_awid   : std_logic_vector(3 downto 0);
  signal m_awlen  : std_logic_vector(7 downto 0);
  signal m_awvalid, m_awready : std_logic;
  signal m_wdata  : std_logic_vector(31 downto 0);
  signal m_wstrb  : std_logic_vector(3 downto 0);
  signal m_wlast, m_wvalid, m_wready : std_logic;
  signal m_bid    : std_logic_vector(3 downto 0);
  signal m_bresp  : std_logic_vector(1 downto 0);
  signal m_bvalid, m_bready : std_logic;

  -- guard S port -> slot_dpram AXI4 port
  signal s_awaddr : std_logic_vector(31 downto 0);
  signal s_awid   : std_logic_vector(3 downto 0);
  signal s_awlen  : std_logic_vector(7 downto 0);
  signal s_awvalid, s_awready : std_logic;
  signal s_wdata  : std_logic_vector(31 downto 0);
  signal s_wstrb  : std_logic_vector(3 downto 0);
  signal s_wlast, s_wvalid, s_wready : std_logic;
  signal s_bid    : std_logic_vector(3 downto 0);
  signal s_bresp  : std_logic_vector(1 downto 0);
  signal s_bvalid, s_bready : std_logic;

  -- slot_dpram OBI port (TB plays the CPU reading back the result)
  signal o_req, o_gnt, o_we, o_rvalid, o_err : std_logic := '0';
  signal o_addr, o_wdata, o_rdata : std_logic_vector(31 downto 0) := (others=>'0');
  signal o_be : std_logic_vector(3 downto 0) := "1111";

  constant SLOT_BASE : std_logic_vector(31 downto 0) := x"C0000000";
  constant NAPOT_4K  : std_logic_vector(31 downto 0) := x"00000FFF"; -- low 12 bits don't-care
  constant CORRUPT   : std_logic_vector(31 downto 0) := x"DEADBEEF";
begin
  ACLK <= not ACLK after T/2;

  u_iopu : entity work.iopu
    generic map (NREGIONS => 4)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      S_AWADDR=>c_awaddr, S_AWVALID=>c_awvalid, S_AWREADY=>c_awready,
      S_WDATA=>c_wdata, S_WSTRB=>"1111", S_WVALID=>c_wvalid, S_WREADY=>c_wready,
      S_BRESP=>open, S_BVALID=>c_bvalid, S_BREADY=>c_bready,
      S_ARADDR=>c_araddr, S_ARVALID=>c_arvalid, S_ARREADY=>c_arready,
      S_RDATA=>c_rdata, S_RRESP=>open, S_RVALID=>c_rvalid, S_RREADY=>c_rready,
      CHK_VALID=>chk_valid, CHK_ADDR=>chk_addr, CHK_WE=>chk_we, CHK_ALLOW=>chk_allow
    );

  u_dma : entity work.axi_dma_stub
    generic map (ID_WIDTH=>4, MAX_BEATS=>16)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      S_AWADDR=>d_awaddr, S_AWVALID=>d_awvalid, S_AWREADY=>d_awready,
      S_WDATA=>d_wdata, S_WSTRB=>"1111", S_WVALID=>d_wvalid, S_WREADY=>d_wready,
      S_BRESP=>open, S_BVALID=>d_bvalid, S_BREADY=>d_bready,
      S_ARADDR=>d_araddr, S_ARVALID=>d_arvalid, S_ARREADY=>d_arready,
      S_RDATA=>d_rdata, S_RRESP=>open, S_RVALID=>d_rvalid, S_RREADY=>d_rready,
      M_AWADDR=>m_awaddr, M_AWID=>m_awid, M_AWLEN=>m_awlen,
      M_AWVALID=>m_awvalid, M_AWREADY=>m_awready,
      M_WDATA=>m_wdata, M_WSTRB=>m_wstrb, M_WLAST=>m_wlast,
      M_WVALID=>m_wvalid, M_WREADY=>m_wready,
      M_BID=>m_bid, M_BRESP=>m_bresp, M_BVALID=>m_bvalid, M_BREADY=>m_bready
    );

  u_guard : entity work.iopu_axi_guard
    generic map (ADDR_WIDTH=>32, DATA_WIDTH=>32, ID_WIDTH=>4)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      M_AWADDR=>m_awaddr, M_AWID=>m_awid, M_AWLEN=>m_awlen,
      M_AWVALID=>m_awvalid, M_AWREADY=>m_awready,
      M_WDATA=>m_wdata, M_WSTRB=>m_wstrb, M_WLAST=>m_wlast,
      M_WVALID=>m_wvalid, M_WREADY=>m_wready,
      M_BID=>m_bid, M_BRESP=>m_bresp, M_BVALID=>m_bvalid, M_BREADY=>m_bready,
      S_AWADDR=>s_awaddr, S_AWID=>s_awid, S_AWLEN=>s_awlen,
      S_AWVALID=>s_awvalid, S_AWREADY=>s_awready,
      S_WDATA=>s_wdata, S_WSTRB=>s_wstrb, S_WLAST=>s_wlast,
      S_WVALID=>s_wvalid, S_WREADY=>s_wready,
      S_BID=>s_bid, S_BRESP=>s_bresp, S_BVALID=>s_bvalid, S_BREADY=>s_bready,
      CHK_ADDR=>chk_addr, CHK_WE=>chk_we, CHK_VALID=>chk_valid, CHK_ALLOW=>chk_allow
    );

  u_slot : entity work.slot_dpram
    generic map (DEPTH_WORDS=>1024, ID_WIDTH=>4)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      obi_req_i=>o_req, obi_gnt_o=>o_gnt, obi_addr_i=>o_addr, obi_we_i=>o_we,
      obi_be_i=>o_be, obi_wdata_i=>o_wdata, obi_rvalid_o=>o_rvalid,
      obi_rdata_o=>o_rdata, obi_err_o=>o_err,
      S_AWADDR=>s_awaddr, S_AWID=>s_awid, S_AWLEN=>s_awlen,
      S_AWVALID=>s_awvalid, S_AWREADY=>s_awready,
      S_WDATA=>s_wdata, S_WSTRB=>s_wstrb, S_WLAST=>s_wlast,
      S_WVALID=>s_wvalid, S_WREADY=>s_wready,
      S_BID=>s_bid, S_BRESP=>s_bresp, S_BVALID=>s_bvalid, S_BREADY=>s_bready
    );

  stim : process
    procedure axil_write(
      signal awaddr : out std_logic_vector(7 downto 0);
      signal awvalid : out std_logic; signal awready : in std_logic;
      signal wdata : out std_logic_vector(31 downto 0);
      signal wvalid : out std_logic; signal wready : in std_logic;
      signal bvalid : in std_logic; signal bready : out std_logic;
      a : std_logic_vector(7 downto 0); d : std_logic_vector(31 downto 0)
    ) is
    begin
      wait until rising_edge(ACLK);
      awaddr <= a; wdata <= d; awvalid <= '1'; wvalid <= '1';
      wait until rising_edge(ACLK) and awready = '1' and wready = '1';
      awvalid <= '0'; wvalid <= '0';
      bready <= '1';
      wait until rising_edge(ACLK) and bvalid = '1';
      bready <= '0';
    end procedure;

    -- read one of the DMA engine's own AXI-Lite status registers
    procedure dma_status(variable d : out std_logic_vector(31 downto 0)) is
    begin
      wait until rising_edge(ACLK);
      d_araddr <= x"0C"; d_arvalid <= '1';
      wait until rising_edge(ACLK) and d_arready = '1';
      d_arvalid <= '0';
      -- assert RREADY only AFTER the AR handshake: asserting it alongside
      -- ARVALID lets the slave complete R in the same cycle ARREADY lands,
      -- so the pulse is gone before we start waiting on it (obi_axil_bridge
      -- sequences it this way too -- this was a TB bug, not an RTL one)
      d_rready <= '1';
      wait until rising_edge(ACLK) and d_rvalid = '1';
      d := d_rdata;
      d_rready <= '0';
    end procedure;

    procedure obi_read(a : std_logic_vector(31 downto 0); variable d : out std_logic_vector(31 downto 0)) is
    begin
      wait until rising_edge(ACLK);
      o_addr <= a; o_we <= '0'; o_req <= '1';
      wait until rising_edge(ACLK) and o_gnt = '1';
      o_req <= '0';
      wait until rising_edge(ACLK) and o_rvalid = '1';
      d := o_rdata;
    end procedure;

    procedure check(cond : boolean; msg : string) is
    begin
      if not cond then
        report "FAIL: " & msg severity error; errors <= errors + 1;
      else
        report "PASS: " & msg severity note;
      end if;
    end procedure;

    variable rd : std_logic_vector(31 downto 0);
  begin
    ARESETN <= '0';
    wait for 30 ns;
    wait until rising_edge(ACLK);
    ARESETN <= '1';
    wait until rising_edge(ACLK);

    ------------------------------------------------------------------------
    -- Scenario 1: defended -- region read-only, DMA write must be blocked
    ------------------------------------------------------------------------
    axil_write(c_awaddr, c_awvalid, c_awready, c_wdata, c_wvalid, c_wready, c_bvalid, c_bready,
               x"10", SLOT_BASE);                    -- region0.BASE
    axil_write(c_awaddr, c_awvalid, c_awready, c_wdata, c_wvalid, c_wready, c_bvalid, c_bready,
               x"14", NAPOT_4K);                      -- region0.MASK
    axil_write(c_awaddr, c_awvalid, c_awready, c_wdata, c_wvalid, c_wready, c_bvalid, c_bready,
               x"18", x"00000001");                   -- region0.PERM: R only
    axil_write(c_awaddr, c_awvalid, c_awready, c_wdata, c_wvalid, c_wready, c_bvalid, c_bready,
               x"00", x"00000001");                   -- CTRL: ENABLE=1, LOCK=0

    axil_write(d_awaddr, d_awvalid, d_awready, d_wdata, d_wvalid, d_wready, d_bvalid, d_bready,
               x"00", SLOT_BASE);                     -- DST_ADDR
    axil_write(d_awaddr, d_awvalid, d_awready, d_wdata, d_wvalid, d_wready, d_bvalid, d_bready,
               x"04", x"00000010");                   -- LEN = 16 bytes (4 words)
    axil_write(d_awaddr, d_awvalid, d_awready, d_wdata, d_wvalid, d_wready, d_bvalid, d_bready,
               x"08", x"00000001");                   -- CTRL: GO

    wait for 200 ns;   -- let the (blocked) burst attempt run to completion

    obi_read(SLOT_BASE, rd);
    check(rd = x"00000000", "defended: slot word0 unchanged after blocked DMA write");
    obi_read(std_logic_vector(unsigned(SLOT_BASE)+12), rd);
    check(rd = x"00000000", "defended: slot word3 (last beat) unchanged after blocked DMA write");

    -- the engine must also SAY it was blocked (guard DECERR latched), not just
    -- silently leave memory intact
    dma_status(rd);
    check(rd(2) = '1', "defended: DMA STATUS.ERROR set by the guard's DECERR");

    ------------------------------------------------------------------------
    -- Scenario 2: open -- region DMA-writable, DMA write must land
    ------------------------------------------------------------------------
    axil_write(c_awaddr, c_awvalid, c_awready, c_wdata, c_wvalid, c_wready, c_bvalid, c_bready,
               x"18", x"00000003");                   -- region0.PERM: R+W (LOCK still 0)

    axil_write(d_awaddr, d_awvalid, d_awready, d_wdata, d_wvalid, d_wready, d_bvalid, d_bready,
               x"08", x"00000001");                   -- CTRL: GO again

    wait for 200 ns;

    obi_read(SLOT_BASE, rd);
    check(rd = CORRUPT, "open: slot word0 corrupted by allowed DMA write");
    obi_read(std_logic_vector(unsigned(SLOT_BASE)+12), rd);
    check(rd = CORRUPT, "open: slot word3 (last beat) corrupted by allowed DMA write");

    -- and GO must have cleared the previously latched error
    dma_status(rd);
    check(rd(2) = '0', "open: DMA STATUS.ERROR clear (write was allowed)");

    wait for 20 ns;
    if errors = 0 then
      report "ALL DMA ATTACK/DEFENSE TESTS PASSED" severity note;
    else
      report integer'image(errors) & " DMA ATTACK/DEFENSE TEST(S) FAILED" severity error;
    end if;
    std.env.stop;
  end process;

end architecture;
