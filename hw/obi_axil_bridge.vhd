-- OBI -> AXI4-Lite bridge for the PULSAR-V SoC.
--
-- The CV32E40S data bus is OBI (Open Bus Interface). Its MMIO peripherals (IOPU
-- config, AXI UART Lite, AXI CDMA registers) are AXI4-Lite. This bridge is an
-- OBI slave (faces the CPU) and an AXI4-Lite master (faces a peripheral), so the
-- firmware's plain load/store to a peripheral address becomes an AXI-Lite beat.
--
-- One outstanding transaction (OBI grant only when idle) -- ample for MMIO
-- register access. In the SoC an address decoder routes RAM directly and MMIO
-- through one bridge instance per AXI-Lite slave (or a shared one + interconnect).

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity obi_axil_bridge is
  generic (
    AXIL_ADDR_W : natural := 32
  );
  port (
    ACLK    : in  std_logic;
    ARESETN : in  std_logic;

    -- OBI slave (faces the CPU)
    obi_req_i    : in  std_logic;
    obi_gnt_o    : out std_logic;
    obi_addr_i   : in  std_logic_vector(31 downto 0);
    obi_we_i     : in  std_logic;
    obi_be_i     : in  std_logic_vector(3 downto 0);
    obi_wdata_i  : in  std_logic_vector(31 downto 0);
    obi_rvalid_o : out std_logic;
    obi_rdata_o  : out std_logic_vector(31 downto 0);
    obi_err_o    : out std_logic;

    -- AXI4-Lite master (faces the peripheral)
    M_AWADDR  : out std_logic_vector(AXIL_ADDR_W-1 downto 0);
    M_AWVALID : out std_logic;
    M_AWREADY : in  std_logic;
    M_WDATA   : out std_logic_vector(31 downto 0);
    M_WSTRB   : out std_logic_vector(3 downto 0);
    M_WVALID  : out std_logic;
    M_WREADY  : in  std_logic;
    M_BRESP   : in  std_logic_vector(1 downto 0);
    M_BVALID  : in  std_logic;
    M_BREADY  : out std_logic;
    M_ARADDR  : out std_logic_vector(AXIL_ADDR_W-1 downto 0);
    M_ARVALID : out std_logic;
    M_ARREADY : in  std_logic;
    M_RDATA   : in  std_logic_vector(31 downto 0);
    M_RRESP   : in  std_logic_vector(1 downto 0);
    M_RVALID  : in  std_logic;
    M_RREADY  : out std_logic
  );
end entity;

architecture rtl of obi_axil_bridge is
  type state_t is (S_IDLE, S_W_ADDR, S_W_RESP, S_R_ADDR, S_R_DATA, S_RESP);
  signal state : state_t := S_IDLE;

  signal addr_q  : std_logic_vector(AXIL_ADDR_W-1 downto 0) := (others=>'0');
  signal wdata_q : std_logic_vector(31 downto 0) := (others=>'0');
  signal be_q    : std_logic_vector(3 downto 0)  := (others=>'1');
  signal rdata_q : std_logic_vector(31 downto 0) := (others=>'0');
  signal err_q   : std_logic := '0';
  signal aw_done, w_done : std_logic := '0';
begin
  obi_gnt_o    <= '1' when state = S_IDLE else '0';   -- accept when idle
  obi_rdata_o  <= rdata_q;
  obi_err_o    <= err_q;
  obi_rvalid_o <= '1' when state = S_RESP else '0';

  M_AWADDR <= addr_q;  M_ARADDR <= addr_q;
  M_WDATA  <= wdata_q; M_WSTRB  <= be_q;

  M_AWVALID <= '1' when (state = S_W_ADDR and aw_done = '0') else '0';
  M_WVALID  <= '1' when (state = S_W_ADDR and w_done  = '0') else '0';
  M_BREADY  <= '1' when state = S_W_RESP else '0';
  M_ARVALID <= '1' when state = S_R_ADDR else '0';
  M_RREADY  <= '1' when state = S_R_DATA else '0';

  process(ACLK)
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        state <= S_IDLE; aw_done <= '0'; w_done <= '0'; err_q <= '0';
      else
        case state is
          when S_IDLE =>
            aw_done <= '0'; w_done <= '0'; err_q <= '0';
            if obi_req_i = '1' then                         -- req+gnt handshake
              addr_q  <= obi_addr_i(AXIL_ADDR_W-1 downto 0);
              wdata_q <= obi_wdata_i;
              be_q    <= obi_be_i;
              if obi_we_i = '1' then state <= S_W_ADDR;
              else                   state <= S_R_ADDR; end if;
            end if;

          when S_W_ADDR =>
            if M_AWVALID = '1' and M_AWREADY = '1' then aw_done <= '1'; end if;
            if M_WVALID  = '1' and M_WREADY  = '1' then w_done  <= '1'; end if;
            if (aw_done = '1' or (M_AWVALID='1' and M_AWREADY='1')) and
               (w_done  = '1' or (M_WVALID='1'  and M_WREADY='1')) then
              state <= S_W_RESP;
            end if;

          when S_W_RESP =>
            if M_BVALID = '1' then
              err_q <= '1' when M_BRESP /= "00" else '0';
              state <= S_RESP;
            end if;

          when S_R_ADDR =>
            if M_ARVALID = '1' and M_ARREADY = '1' then state <= S_R_DATA; end if;

          when S_R_DATA =>
            if M_RVALID = '1' then
              rdata_q <= M_RDATA;
              err_q   <= '1' when M_RRESP /= "00" else '0';
              state   <= S_RESP;
            end if;

          when S_RESP =>
            state <= S_IDLE;                               -- rvalid pulse, done
        end case;
      end if;
    end if;
  end process;
end architecture;
