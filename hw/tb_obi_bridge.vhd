-- End-to-end CPU path TB: mock OBI master -> obi_axil_bridge -> IOPU (AXI-Lite).
-- Proves the firmware's plain load/store to an IOPU register works through the
-- bridge: write CTRL and a region PERM, read them back, check values.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity tb_obi_bridge is
end entity;

architecture sim of tb_obi_bridge is
  constant T : time := 10 ns;
  signal ACLK : std_logic := '0';
  signal ARESETN : std_logic := '0';

  -- OBI master side
  signal req    : std_logic := '0';
  signal gnt    : std_logic;
  signal addr   : std_logic_vector(31 downto 0) := (others=>'0');
  signal we     : std_logic := '0';
  signal be     : std_logic_vector(3 downto 0) := "1111";
  signal wdata  : std_logic_vector(31 downto 0) := (others=>'0');
  signal rvalid : std_logic;
  signal rdata  : std_logic_vector(31 downto 0);
  signal err    : std_logic;

  -- bridge <-> IOPU AXI-Lite
  signal awaddr : std_logic_vector(7 downto 0);
  signal awvalid, awready : std_logic;
  signal wd     : std_logic_vector(31 downto 0);
  signal wstrb  : std_logic_vector(3 downto 0);
  signal wvalid, wready : std_logic;
  signal bresp  : std_logic_vector(1 downto 0);
  signal bvalid, bready : std_logic;
  signal araddr : std_logic_vector(7 downto 0);
  signal arvalid, arready : std_logic;
  signal rd     : std_logic_vector(31 downto 0);
  signal rresp  : std_logic_vector(1 downto 0);
  signal rvld, rrdy : std_logic;

  -- IOPU check port (unused here — tied off)
  signal chk_valid : std_logic := '0';
  signal chk_addr  : std_logic_vector(31 downto 0) := (others=>'0');
  signal chk_we    : std_logic := '0';
  signal chk_allow : std_logic;

  signal errors : integer := 0;
begin
  ACLK <= not ACLK after T/2;

  u_bridge : entity work.obi_axil_bridge
    generic map (AXIL_ADDR_W => 8)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      obi_req_i=>req, obi_gnt_o=>gnt, obi_addr_i=>addr, obi_we_i=>we,
      obi_be_i=>be, obi_wdata_i=>wdata, obi_rvalid_o=>rvalid,
      obi_rdata_o=>rdata, obi_err_o=>err,
      M_AWADDR=>awaddr, M_AWVALID=>awvalid, M_AWREADY=>awready,
      M_WDATA=>wd, M_WSTRB=>wstrb, M_WVALID=>wvalid, M_WREADY=>wready,
      M_BRESP=>bresp, M_BVALID=>bvalid, M_BREADY=>bready,
      M_ARADDR=>araddr, M_ARVALID=>arvalid, M_ARREADY=>arready,
      M_RDATA=>rd, M_RRESP=>rresp, M_RVALID=>rvld, M_RREADY=>rrdy
    );

  u_iopu : entity work.iopu
    generic map (NREGIONS => 4)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      S_AWADDR=>awaddr, S_AWVALID=>awvalid, S_AWREADY=>awready,
      S_WDATA=>wd, S_WSTRB=>wstrb, S_WVALID=>wvalid, S_WREADY=>wready,
      S_BRESP=>bresp, S_BVALID=>bvalid, S_BREADY=>bready,
      S_ARADDR=>araddr, S_ARVALID=>arvalid, S_ARREADY=>arready,
      S_RDATA=>rd, S_RRESP=>rresp, S_RVALID=>rvld, S_RREADY=>rrdy,
      CHK_VALID=>chk_valid, CHK_ADDR=>chk_addr, CHK_WE=>chk_we, CHK_ALLOW=>chk_allow
    );

  stim : process
    procedure obi_write(a : std_logic_vector(31 downto 0);
                        d : std_logic_vector(31 downto 0)) is
    begin
      addr<=a; wdata<=d; we<='1'; be<="1111"; req<='1';
      loop wait until rising_edge(ACLK); exit when gnt='1'; end loop;
      req<='0'; we<='0';
      loop wait until rising_edge(ACLK); exit when rvalid='1'; end loop;
    end procedure;

    procedure obi_read(a : std_logic_vector(31 downto 0);
                       exp : std_logic_vector(31 downto 0); msg : string) is
    begin
      addr<=a; we<='0'; req<='1';
      loop wait until rising_edge(ACLK); exit when gnt='1'; end loop;
      req<='0';
      loop wait until rising_edge(ACLK); exit when rvalid='1'; end loop;
      if rdata /= exp then
        report "FAIL: "&msg&" got "&integer'image(to_integer(unsigned(rdata)))
               severity error; errors<=errors+1;
      else report "ok  : "&msg severity note; end if;
    end procedure;
  begin
    ARESETN<='0'; wait for 4*T; ARESETN<='1';
    wait until rising_edge(ACLK);

    obi_write(x"00000000", x"00000001");                 -- CTRL = ENABLE
    obi_write(x"00000018", x"00000003");                 -- region0 PERM = R|W
    obi_read (x"00000000", x"00000001", "CTRL readback via OBI->AXIL->IOPU");
    obi_read (x"00000018", x"00000003", "region0 PERM readback");
    obi_read (x"00000004", x"00000004", "NREGIONS readback (=4)");

    if errors=0 then report "ALL OBI-BRIDGE TESTS PASSED" severity note;
    else report "OBI-BRIDGE TESTS FAILED" severity failure; end if;
    wait;
  end process;
end architecture;
