-- Deployment top for the PULSAR-V hardware add: the IOPU config/measure unit
-- plus the AXI write guard, wired together (guard's CHK port -> IOPU). This is
-- what gets inserted on the DMA master's write path. Used for out-of-context
-- synthesis to measure the area/timing cost of the PULSAR-V hardware.

library ieee;
use ieee.std_logic_1164.all;

entity pulsarv_iopu_top is
  generic (
    ADDR_WIDTH : natural := 32;
    DATA_WIDTH : natural := 32;
    ID_WIDTH   : natural := 4
  );
  port (
    ACLK    : in  std_logic;
    ARESETN : in  std_logic;

    -- IOPU AXI4-Lite config slave (from the CPU)
    C_AWADDR  : in  std_logic_vector(7 downto 0);
    C_AWVALID : in  std_logic;
    C_AWREADY : out std_logic;
    C_WDATA   : in  std_logic_vector(31 downto 0);
    C_WSTRB   : in  std_logic_vector(3 downto 0);
    C_WVALID  : in  std_logic;
    C_WREADY  : out std_logic;
    C_BRESP   : out std_logic_vector(1 downto 0);
    C_BVALID  : out std_logic;
    C_BREADY  : in  std_logic;
    C_ARADDR  : in  std_logic_vector(7 downto 0);
    C_ARVALID : in  std_logic;
    C_ARREADY : out std_logic;
    C_RDATA   : out std_logic_vector(31 downto 0);
    C_RRESP   : out std_logic_vector(1 downto 0);
    C_RVALID  : out std_logic;
    C_RREADY  : in  std_logic;

    -- DMA master write channel in (M) and guarded write channel out (S)
    M_AWADDR  : in  std_logic_vector(ADDR_WIDTH-1 downto 0);
    M_AWID    : in  std_logic_vector(ID_WIDTH-1 downto 0);
    M_AWLEN   : in  std_logic_vector(7 downto 0);
    M_AWVALID : in  std_logic;
    M_AWREADY : out std_logic;
    M_WDATA   : in  std_logic_vector(DATA_WIDTH-1 downto 0);
    M_WSTRB   : in  std_logic_vector(DATA_WIDTH/8-1 downto 0);
    M_WLAST   : in  std_logic;
    M_WVALID  : in  std_logic;
    M_WREADY  : out std_logic;
    M_BID     : out std_logic_vector(ID_WIDTH-1 downto 0);
    M_BRESP   : out std_logic_vector(1 downto 0);
    M_BVALID  : out std_logic;
    M_BREADY  : in  std_logic;

    S_AWADDR  : out std_logic_vector(ADDR_WIDTH-1 downto 0);
    S_AWID    : out std_logic_vector(ID_WIDTH-1 downto 0);
    S_AWLEN   : out std_logic_vector(7 downto 0);
    S_AWVALID : out std_logic;
    S_AWREADY : in  std_logic;
    S_WDATA   : out std_logic_vector(DATA_WIDTH-1 downto 0);
    S_WSTRB   : out std_logic_vector(DATA_WIDTH/8-1 downto 0);
    S_WLAST   : out std_logic;
    S_WVALID  : out std_logic;
    S_WREADY  : in  std_logic;
    S_BID     : in  std_logic_vector(ID_WIDTH-1 downto 0);
    S_BRESP   : in  std_logic_vector(1 downto 0);
    S_BVALID  : in  std_logic;
    S_BREADY  : out std_logic
  );
end entity;

architecture rtl of pulsarv_iopu_top is
  signal chk_addr  : std_logic_vector(31 downto 0);
  signal chk_we    : std_logic;
  signal chk_valid : std_logic;
  signal chk_allow : std_logic;
begin
  u_iopu : entity work.iopu
    generic map (NREGIONS => 4)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      S_AWADDR=>C_AWADDR, S_AWVALID=>C_AWVALID, S_AWREADY=>C_AWREADY,
      S_WDATA=>C_WDATA, S_WSTRB=>C_WSTRB, S_WVALID=>C_WVALID, S_WREADY=>C_WREADY,
      S_BRESP=>C_BRESP, S_BVALID=>C_BVALID, S_BREADY=>C_BREADY,
      S_ARADDR=>C_ARADDR, S_ARVALID=>C_ARVALID, S_ARREADY=>C_ARREADY,
      S_RDATA=>C_RDATA, S_RRESP=>C_RRESP, S_RVALID=>C_RVALID, S_RREADY=>C_RREADY,
      CHK_VALID=>chk_valid, CHK_ADDR=>chk_addr, CHK_WE=>chk_we, CHK_ALLOW=>chk_allow
    );

  u_guard : entity work.iopu_axi_guard
    generic map (ADDR_WIDTH=>ADDR_WIDTH, DATA_WIDTH=>DATA_WIDTH, ID_WIDTH=>ID_WIDTH)
    port map (
      ACLK=>ACLK, ARESETN=>ARESETN,
      M_AWADDR=>M_AWADDR, M_AWID=>M_AWID, M_AWLEN=>M_AWLEN,
      M_AWVALID=>M_AWVALID, M_AWREADY=>M_AWREADY,
      M_WDATA=>M_WDATA, M_WSTRB=>M_WSTRB, M_WLAST=>M_WLAST,
      M_WVALID=>M_WVALID, M_WREADY=>M_WREADY,
      M_BID=>M_BID, M_BRESP=>M_BRESP, M_BVALID=>M_BVALID, M_BREADY=>M_BREADY,
      S_AWADDR=>S_AWADDR, S_AWID=>S_AWID, S_AWLEN=>S_AWLEN,
      S_AWVALID=>S_AWVALID, S_AWREADY=>S_AWREADY,
      S_WDATA=>S_WDATA, S_WSTRB=>S_WSTRB, S_WLAST=>S_WLAST,
      S_WVALID=>S_WVALID, S_WREADY=>S_WREADY,
      S_BID=>S_BID, S_BRESP=>S_BRESP, S_BVALID=>S_BVALID, S_BREADY=>S_BREADY,
      CHK_ADDR=>chk_addr, CHK_WE=>chk_we, CHK_VALID=>chk_valid, CHK_ALLOW=>chk_allow
    );
end architecture;
