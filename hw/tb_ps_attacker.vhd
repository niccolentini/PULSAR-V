-- External-attacker path: a PS-style AXI4 master (standing in for the ARM
-- application processor) -> ps_axi_attacker -> iopu_axi_guard -> slot_dpram.
--
-- This is the threat-model-realistic version of tb_dma_attack: the master that
-- corrupts the active slot is NOT the attested CV32E40S and is never programmed
-- by it. The test asserts that the IOPU mediates this external master exactly
-- as it mediates the on-chip engine -- blocked with DECERR when the slot is
-- DMA-read-only, landing when the slot is left writable -- and that the DECERR
-- propagates back to the master (so the ARM sees a bus error rather than
-- silently believing the write succeeded).
--
-- Also checks the read channel is answered, since an unanswered read from the
-- PS would hang the ARM on the real board.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use std.env.all;

entity tb_ps_attacker is
end entity;

architecture sim of tb_ps_attacker is
  constant T : time := 10 ns;
  constant IDW : natural := 16;

  signal ACLK : std_logic := '0';
  signal ARESETN : std_logic := '0';
  signal errors : integer := 0;

  -- IOPU config port
  signal c_awaddr : std_logic_vector(7 downto 0) := (others=>'0');
  signal c_awvalid, c_awready, c_wvalid, c_wready : std_logic := '0';
  signal c_wdata : std_logic_vector(31 downto 0) := (others=>'0');
  signal c_bvalid : std_logic; signal c_bready : std_logic := '0';
  signal chk_addr : std_logic_vector(31 downto 0);
  signal chk_we, chk_valid, chk_allow : std_logic;

  -- PS-side master (the ARM)
  signal p_awid : std_logic_vector(IDW-1 downto 0) := (others=>'0');
  signal p_awaddr : std_logic_vector(39 downto 0) := (others=>'0');
  signal p_awlen : std_logic_vector(7 downto 0) := (others=>'0');
  signal p_awvalid, p_awready : std_logic := '0';
  signal p_wdata : std_logic_vector(31 downto 0) := (others=>'0');
  signal p_wstrb : std_logic_vector(3 downto 0) := "1111";
  signal p_wlast, p_wvalid, p_wready : std_logic := '0';
  signal p_bid : std_logic_vector(IDW-1 downto 0);
  signal p_bresp : std_logic_vector(1 downto 0);
  signal p_bvalid : std_logic; signal p_bready : std_logic := '0';
  signal p_arid : std_logic_vector(IDW-1 downto 0) := (others=>'0');
  signal p_araddr : std_logic_vector(39 downto 0) := (others=>'0');
  signal p_arlen : std_logic_vector(7 downto 0) := (others=>'0');
  signal p_arvalid, p_arready : std_logic := '0';
  signal p_rid : std_logic_vector(IDW-1 downto 0);
  signal p_rdata : std_logic_vector(31 downto 0);
  signal p_rresp : std_logic_vector(1 downto 0);
  signal p_rlast, p_rvalid : std_logic; signal p_rready : std_logic := '0';

  -- shim -> guard
  signal m_awaddr : std_logic_vector(31 downto 0);
  signal m_awid : std_logic_vector(IDW-1 downto 0);
  signal m_awlen : std_logic_vector(7 downto 0);
  signal m_awvalid, m_awready : std_logic;
  signal m_wdata : std_logic_vector(31 downto 0);
  signal m_wstrb : std_logic_vector(3 downto 0);
  signal m_wlast, m_wvalid, m_wready : std_logic;
  signal m_bid : std_logic_vector(IDW-1 downto 0);
  signal m_bresp : std_logic_vector(1 downto 0);
  signal m_bvalid, m_bready : std_logic;

  -- guard -> slot
  signal s_awaddr : std_logic_vector(31 downto 0);
  signal s_awid : std_logic_vector(IDW-1 downto 0);
  signal s_awlen : std_logic_vector(7 downto 0);
  signal s_awvalid, s_awready : std_logic;
  signal s_wdata : std_logic_vector(31 downto 0);
  signal s_wstrb : std_logic_vector(3 downto 0);
  signal s_wlast, s_wvalid, s_wready : std_logic;
  signal s_bid : std_logic_vector(IDW-1 downto 0);
  signal s_bresp : std_logic_vector(1 downto 0);
  signal s_bvalid, s_bready : std_logic;

  -- CPU-side OBI read-back of the slot
  signal o_req, o_gnt, o_we, o_rvalid, o_err : std_logic := '0';
  signal o_addr, o_wdata, o_rdata : std_logic_vector(31 downto 0) := (others=>'0');

  signal ps_seen : std_logic;

  constant SLOT : std_logic_vector(31 downto 0) := x"C0000000";
  constant NAPOT_4K : std_logic_vector(31 downto 0) := x"00000FFF";
  -- the PS sees the PL through its own window; only the low bits matter
  constant PS_WIN : std_logic_vector(39 downto 0) := x"0080000000";
  constant PATTERN : std_logic_vector(31 downto 0) := x"DEADBEEF";
  constant RESP_DECERR : std_logic_vector(1 downto 0) := "11";
begin
  ACLK <= not ACLK after T/2;

  u_iopu : entity work.iopu
    generic map (NREGIONS => 4)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      S_AWADDR=>c_awaddr, S_AWVALID=>c_awvalid, S_AWREADY=>c_awready,
      S_WDATA=>c_wdata, S_WSTRB=>"1111", S_WVALID=>c_wvalid, S_WREADY=>c_wready,
      S_BRESP=>open, S_BVALID=>c_bvalid, S_BREADY=>c_bready,
      S_ARADDR=>x"00", S_ARVALID=>'0', S_ARREADY=>open,
      S_RDATA=>open, S_RRESP=>open, S_RVALID=>open, S_RREADY=>'0',
      CHK_VALID=>chk_valid, CHK_ADDR=>chk_addr, CHK_WE=>chk_we, CHK_ALLOW=>chk_allow
    );

  u_shim : entity work.ps_axi_attacker
    generic map (ID_WIDTH=>IDW, SLOT_BASE=>SLOT, SLOT_ADDR_BITS=>12)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      S_AWID=>p_awid, S_AWADDR=>p_awaddr, S_AWLEN=>p_awlen,
      S_AWVALID=>p_awvalid, S_AWREADY=>p_awready,
      S_WDATA=>p_wdata, S_WSTRB=>p_wstrb, S_WLAST=>p_wlast,
      S_WVALID=>p_wvalid, S_WREADY=>p_wready,
      S_BID=>p_bid, S_BRESP=>p_bresp, S_BVALID=>p_bvalid, S_BREADY=>p_bready,
      S_ARID=>p_arid, S_ARADDR=>p_araddr, S_ARLEN=>p_arlen,
      S_ARVALID=>p_arvalid, S_ARREADY=>p_arready,
      S_RID=>p_rid, S_RDATA=>p_rdata, S_RRESP=>p_rresp, S_RLAST=>p_rlast,
      S_RVALID=>p_rvalid, S_RREADY=>p_rready,
      M_AWADDR=>m_awaddr, M_AWID=>m_awid, M_AWLEN=>m_awlen,
      M_AWVALID=>m_awvalid, M_AWREADY=>m_awready,
      M_WDATA=>m_wdata, M_WSTRB=>m_wstrb, M_WLAST=>m_wlast,
      M_WVALID=>m_wvalid, M_WREADY=>m_wready,
      M_BID=>m_bid, M_BRESP=>m_bresp, M_BVALID=>m_bvalid, M_BREADY=>m_bready,
      ps_write_seen_o=>ps_seen
    );

  u_guard : entity work.iopu_axi_guard
    generic map (ADDR_WIDTH=>32, DATA_WIDTH=>32, ID_WIDTH=>IDW)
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
    generic map (DEPTH_WORDS=>1024, ID_WIDTH=>IDW)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      obi_req_i=>o_req, obi_gnt_o=>o_gnt, obi_addr_i=>o_addr, obi_we_i=>o_we,
      obi_be_i=>"1111", obi_wdata_i=>o_wdata, obi_rvalid_o=>o_rvalid,
      obi_rdata_o=>o_rdata, obi_err_o=>o_err,
      S_AWADDR=>s_awaddr, S_AWID=>s_awid, S_AWLEN=>s_awlen,
      S_AWVALID=>s_awvalid, S_AWREADY=>s_awready,
      S_WDATA=>s_wdata, S_WSTRB=>s_wstrb, S_WLAST=>s_wlast,
      S_WVALID=>s_wvalid, S_WREADY=>s_wready,
      S_BID=>s_bid, S_BRESP=>s_bresp, S_BVALID=>s_bvalid, S_BREADY=>s_bready
    );

  stim : process
    procedure cfg(a : std_logic_vector(7 downto 0); d : std_logic_vector(31 downto 0)) is
    begin
      wait until rising_edge(ACLK);
      c_awaddr <= a; c_wdata <= d; c_awvalid <= '1'; c_wvalid <= '1';
      wait until rising_edge(ACLK) and c_awready = '1' and c_wready = '1';
      c_awvalid <= '0'; c_wvalid <= '0'; c_bready <= '1';
      wait until rising_edge(ACLK) and c_bvalid = '1';
      c_bready <= '0';
    end procedure;

    -- One single-beat AXI4 write from the "ARM".
    -- AW and W must be tracked CONCURRENTLY: on the guard's deny path both are
    -- accepted in the same cycle (AW absorbed, W sunk), so waiting for AWREADY
    -- and then separately for WREADY misses the W handshake and deadlocks.
    procedure ps_write(off : std_logic_vector(11 downto 0);
                       d : std_logic_vector(31 downto 0);
                       variable resp : out std_logic_vector(1 downto 0)) is
      variable aw_done, w_done : boolean := false;
    begin
      aw_done := false; w_done := false;
      wait until rising_edge(ACLK);
      p_awaddr <= PS_WIN(39 downto 12) & off;
      p_awid <= x"0007"; p_awlen <= x"00"; p_awvalid <= '1';
      p_wdata <= d; p_wlast <= '1'; p_wvalid <= '1'; p_bready <= '1';

      while not (aw_done and w_done) loop
        wait until rising_edge(ACLK);
        if (not aw_done) and p_awready = '1' then
          aw_done := true; p_awvalid <= '0';
        end if;
        if (not w_done) and p_wready = '1' then
          w_done := true; p_wvalid <= '0'; p_wlast <= '0';
        end if;
      end loop;

      wait until rising_edge(ACLK) and p_bvalid = '1';
      resp := p_bresp;
      p_bready <= '0';
    end procedure;

    procedure obi_read(a : std_logic_vector(31 downto 0);
                       variable d : out std_logic_vector(31 downto 0)) is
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

    variable resp : std_logic_vector(1 downto 0);
    variable rd : std_logic_vector(31 downto 0);
  begin
    ARESETN <= '0';
    wait for 30 ns;
    wait until rising_edge(ACLK);
    ARESETN <= '1';
    wait until rising_edge(ACLK);

    ------------------------------------------------------------------
    report "--- defended: slot DMA-read-only, external PS write must be blocked ---"
      severity note;
    cfg(x"10", SLOT); cfg(x"14", NAPOT_4K); cfg(x"18", x"00000001"); -- R only
    cfg(x"00", x"00000003");                                        -- ENABLE|LOCK

    ps_write(x"000", PATTERN, resp);
    check(resp = RESP_DECERR,
          "defended: ARM receives DECERR for the blocked write");
    obi_read(SLOT, rd);
    check(rd = x"00000000",
          "defended: slot untouched by the external master");
    check(ps_seen = '1', "PS write was observed by the shim (LED bit)");

    ------------------------------------------------------------------
    report "--- open: slot DMA-writable, external PS write must land ---"
      severity note;
    -- fresh unit: LOCK is immutable until reset, so drop reset to reconfigure
    ARESETN <= '0'; wait for 30 ns; wait until rising_edge(ACLK);
    ARESETN <= '1'; wait until rising_edge(ACLK);
    cfg(x"10", SLOT); cfg(x"14", NAPOT_4K); cfg(x"18", x"00000003"); -- R+W
    cfg(x"00", x"00000001");                                        -- ENABLE

    ps_write(x"000", PATTERN, resp);
    check(resp = "00", "open: ARM receives OKAY");
    obi_read(SLOT, rd);
    check(rd = PATTERN,
          "open: active slot corrupted by the EXTERNAL master (no CPU involvement)");

    -- a second word, to show it is a real memory path and not a one-off
    ps_write(x"010", x"CAFEBABE", resp);
    obi_read(std_logic_vector(unsigned(SLOT) + 16), rd);
    check(rd = x"CAFEBABE", "open: second external write lands at the right offset");

    ------------------------------------------------------------------
    report "--- read channel must answer (an unanswered read hangs the ARM) ---"
      severity note;
    wait until rising_edge(ACLK);
    p_araddr <= PS_WIN; p_arid <= x"0009"; p_arlen <= x"00";
    p_arvalid <= '1'; p_rready <= '1';
    wait until rising_edge(ACLK) and p_arready = '1';
    p_arvalid <= '0';
    wait until rising_edge(ACLK) and p_rvalid = '1';
    check(p_rlast = '1' and p_rresp = "00" and p_rid = x"0009",
          "single-beat read answered with OKAY/RLAST and correct ID");
    p_rready <= '0';

    wait for 20 ns;
    if errors = 0 then
      report "ALL PS EXTERNAL-ATTACKER TESTS PASSED" severity note;
    else
      report integer'image(errors) & " PS ATTACKER TEST(S) FAILED" severity error;
    end if;
    std.env.stop;
  end process;

end architecture;
