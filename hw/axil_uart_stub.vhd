-- Minimal AXI4-Lite UART stand-in for the SoC connectivity/overhead build.
--
-- This is NOT a serial UART (no baud generator, no TX/RX pins) -- it exists
-- to occupy UART_BASE on the AXI-Lite fabric so the decoder/bridge/address-
-- map story is exercisable end-to-end without depending on a specific vendor
-- UART IP's exact register interface. Board day swaps this for AXI UART Lite
-- (`firmware/uart_hw.c` already targets that IP's real register layout) --
-- a mechanical swap of one AXI-Lite slave for another, same bus contract.
--
-- Register map (byte offset, matches firmware/uart_hw.c's simple model):
--   0x0 TXDATA  (W)  -- byte written here is "transmitted" (latched, observable)
--   0x4 STATUS  (RO) -- bit0 TX_FULL, always 0 (this stub is never busy)

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity axil_uart_stub is
  port (
    ACLK    : in  std_logic;
    ARESETN : in  std_logic;

    S_AWADDR  : in  std_logic_vector(3 downto 0);
    S_AWVALID : in  std_logic;
    S_AWREADY : out std_logic;
    S_WDATA   : in  std_logic_vector(31 downto 0);
    S_WSTRB   : in  std_logic_vector(3 downto 0);
    S_WVALID  : in  std_logic;
    S_WREADY  : out std_logic;
    S_BRESP   : out std_logic_vector(1 downto 0);
    S_BVALID  : out std_logic;
    S_BREADY  : in  std_logic;
    S_ARADDR  : in  std_logic_vector(3 downto 0);
    S_ARVALID : in  std_logic;
    S_ARREADY : out std_logic;
    S_RDATA   : out std_logic_vector(31 downto 0);
    S_RRESP   : out std_logic_vector(1 downto 0);
    S_RVALID  : out std_logic;
    S_RREADY  : in  std_logic;

    tx_byte_o  : out std_logic_vector(7 downto 0);   -- last byte written (observation)
    tx_pulse_o : out std_logic                        -- one-cycle strobe on write
  );
end entity;

architecture rtl of axil_uart_stub is
  signal awready_i, wready_i, bvalid_i : std_logic := '0';
  signal arready_i, rvalid_i : std_logic := '0';
  signal rdata_i : std_logic_vector(31 downto 0) := (others => '0');
begin
  S_AWREADY <= awready_i;
  S_WREADY  <= wready_i;
  S_BVALID  <= bvalid_i;
  S_BRESP   <= "00";
  S_ARREADY <= arready_i;
  S_RVALID  <= rvalid_i;
  S_RDATA   <= rdata_i;
  S_RRESP   <= "00";

  write_proc : process(ACLK)
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        awready_i <= '0'; wready_i <= '0'; bvalid_i <= '0';
        tx_byte_o <= (others => '0'); tx_pulse_o <= '0';
      else
        tx_pulse_o <= '0';
        if awready_i = '0' and S_AWVALID = '1' and S_WVALID = '1' then
          awready_i <= '1'; wready_i <= '1';
          if S_AWADDR(3 downto 2) = "00" then   -- TXDATA
            tx_byte_o  <= S_WDATA(7 downto 0);
            tx_pulse_o <= '1';
          end if;
          bvalid_i <= '1';
        else
          awready_i <= '0'; wready_i <= '0';
          if bvalid_i = '1' and S_BREADY = '1' then
            bvalid_i <= '0';
          end if;
        end if;
      end if;
    end if;
  end process;

  read_proc : process(ACLK)
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        arready_i <= '0'; rvalid_i <= '0'; rdata_i <= (others => '0');
      else
        if arready_i = '0' and S_ARVALID = '1' then
          arready_i <= '1';
          rdata_i   <= (others => '0');   -- STATUS: TX_FULL=0, always ready
          rvalid_i  <= '1';
        else
          arready_i <= '0';
          if rvalid_i = '1' and S_RREADY = '1' then
            rvalid_i <= '0';
          end if;
        end if;
      end if;
    end if;
  end process;

end architecture;
