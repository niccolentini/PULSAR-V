-- OBI address decoder/mux for the PULSAR-V SoC data bus.
--
-- Sits between the CV32E40S data OBI port (single master) and five OBI slave
-- ports: local data RAM, the "active slot" BRAM (the attack target), and three
-- MMIO peripherals reached through one obi_axil_bridge instance each (UART,
-- IOPU config, AXI DMA/CDMA registers). Decision is on addr(31 downto 20) --
-- each region is a 1 MiB, 1 MiB-aligned window, matching the fixed bring-up
-- address map:
--   RAM   0x0000_0000 - 0x000F_FFFF  (default: no match also routes here? no --
--                                     explicit base, unmatched addr = error)
--   IOPU  0x4000_0000 - 0x400F_FFFF
--   DMA   0x4040_0000 - 0x404F_FFFF
--   UART  0x4060_0000 - 0x406F_FFFF
--   SLOT  0xC000_0000 - 0xC00F_FFFF
--
-- One outstanding transaction: grants only when idle, then waits for the
-- selected slave's rvalid before returning to idle (mirrors obi_axil_bridge's
-- single-outstanding contract, so the CPU sees one consistent OBI slave).
-- An address matching no window is granted immediately with obi_err_o='1' and
-- a one-cycle rvalid pulse (fail-closed, unlike the IOPU's default-allow).

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity obi_decoder is
  port (
    ACLK    : in  std_logic;
    ARESETN : in  std_logic;

    -- CPU-facing OBI slave port
    obi_req_i    : in  std_logic;
    obi_gnt_o    : out std_logic;
    obi_addr_i   : in  std_logic_vector(31 downto 0);
    obi_we_i     : in  std_logic;
    obi_be_i     : in  std_logic_vector(3 downto 0);
    obi_wdata_i  : in  std_logic_vector(31 downto 0);
    obi_rvalid_o : out std_logic;
    obi_rdata_o  : out std_logic_vector(31 downto 0);
    obi_err_o    : out std_logic;

    -- downstream OBI master ports (one per slave)
    ram_req_o    : out std_logic;
    ram_gnt_i    : in  std_logic;
    ram_rvalid_i : in  std_logic;
    ram_rdata_i  : in  std_logic_vector(31 downto 0);
    ram_err_i    : in  std_logic;

    slot_req_o    : out std_logic;
    slot_gnt_i    : in  std_logic;
    slot_rvalid_i : in  std_logic;
    slot_rdata_i  : in  std_logic_vector(31 downto 0);
    slot_err_i    : in  std_logic;

    uart_req_o    : out std_logic;
    uart_gnt_i    : in  std_logic;
    uart_rvalid_i : in  std_logic;
    uart_rdata_i  : in  std_logic_vector(31 downto 0);
    uart_err_i    : in  std_logic;

    iopu_req_o    : out std_logic;
    iopu_gnt_i    : in  std_logic;
    iopu_rvalid_i : in  std_logic;
    iopu_rdata_i  : in  std_logic_vector(31 downto 0);
    iopu_err_i    : in  std_logic;

    dma_req_o    : out std_logic;
    dma_gnt_i    : in  std_logic;
    dma_rvalid_i : in  std_logic;
    dma_rdata_i  : in  std_logic_vector(31 downto 0);
    dma_err_i    : in  std_logic;

    -- shared, broadcast to whichever slave is addressed
    slv_addr_o  : out std_logic_vector(31 downto 0);
    slv_we_o    : out std_logic;
    slv_be_o    : out std_logic_vector(3 downto 0);
    slv_wdata_o : out std_logic_vector(31 downto 0)
  );
end entity;

architecture rtl of obi_decoder is
  constant RAM_BASE  : std_logic_vector(11 downto 0) := x"000";
  constant IOPU_BASE : std_logic_vector(11 downto 0) := x"400";
  constant DMA_BASE  : std_logic_vector(11 downto 0) := x"404";
  constant UART_BASE : std_logic_vector(11 downto 0) := x"406";
  constant SLOT_BASE : std_logic_vector(11 downto 0) := x"C00";

  type sel_t is (SEL_NONE, SEL_RAM, SEL_SLOT, SEL_UART, SEL_IOPU, SEL_DMA);
  signal sel      : sel_t := SEL_NONE;  -- combinational decode of obi_addr_i
  signal sel_q    : sel_t := SEL_NONE;  -- latched at grant time (addr may move after gnt)
  signal pending  : std_logic := '0';   -- '1' between grant and response
begin

  slv_addr_o  <= obi_addr_i;
  slv_we_o    <= obi_we_i;
  slv_be_o    <= obi_be_i;
  slv_wdata_o <= obi_wdata_i;

  -- combinational address decode of the next transaction
  process(obi_addr_i)
    variable top : std_logic_vector(11 downto 0);
  begin
    top := obi_addr_i(31 downto 20);
    if    top = RAM_BASE  then sel <= SEL_RAM;
    elsif top = SLOT_BASE then sel <= SEL_SLOT;
    elsif top = UART_BASE then sel <= SEL_UART;
    elsif top = IOPU_BASE then sel <= SEL_IOPU;
    elsif top = DMA_BASE  then sel <= SEL_DMA;
    else                       sel <= SEL_NONE;
    end if;
  end process;

  -- steer req to the selected slave only while idle (single outstanding)
  ram_req_o  <= '1' when (obi_req_i = '1' and pending = '0' and sel = SEL_RAM)  else '0';
  slot_req_o <= '1' when (obi_req_i = '1' and pending = '0' and sel = SEL_SLOT) else '0';
  uart_req_o <= '1' when (obi_req_i = '1' and pending = '0' and sel = SEL_UART) else '0';
  iopu_req_o <= '1' when (obi_req_i = '1' and pending = '0' and sel = SEL_IOPU) else '0';
  dma_req_o  <= '1' when (obi_req_i = '1' and pending = '0' and sel = SEL_DMA)  else '0';

  -- unmapped address: grant immediately (do not hang the CPU), error next cycle
  obi_gnt_o <= '1' when (obi_req_i = '1' and pending = '0') else '0';

  process(ACLK)
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        pending <= '0';
        sel_q        <= SEL_NONE;
        obi_rvalid_o <= '0';
        obi_rdata_o  <= (others => '0');
        obi_err_o    <= '0';
      else
        obi_rvalid_o <= '0';
        obi_err_o    <= '0';

        if pending = '0' then
          if obi_req_i = '1' then
            -- latch the decode of THIS cycle's (granted) address; the CPU may
            -- present a new address next cycle before the response arrives
            sel_q   <= sel;
            pending <= '1';
          end if;
        else
          case sel_q is
            when SEL_NONE =>
              obi_rvalid_o <= '1';
              obi_rdata_o  <= (others => '0');
              obi_err_o    <= '1';
              pending      <= '0';
            when SEL_RAM =>
              if ram_rvalid_i = '1' then
                obi_rvalid_o <= '1'; obi_rdata_o <= ram_rdata_i; obi_err_o <= ram_err_i;
                pending <= '0';
              end if;
            when SEL_SLOT =>
              if slot_rvalid_i = '1' then
                obi_rvalid_o <= '1'; obi_rdata_o <= slot_rdata_i; obi_err_o <= slot_err_i;
                pending <= '0';
              end if;
            when SEL_UART =>
              if uart_rvalid_i = '1' then
                obi_rvalid_o <= '1'; obi_rdata_o <= uart_rdata_i; obi_err_o <= uart_err_i;
                pending <= '0';
              end if;
            when SEL_IOPU =>
              if iopu_rvalid_i = '1' then
                obi_rvalid_o <= '1'; obi_rdata_o <= iopu_rdata_i; obi_err_o <= iopu_err_i;
                pending <= '0';
              end if;
            when SEL_DMA =>
              if dma_rvalid_i = '1' then
                obi_rvalid_o <= '1'; obi_rdata_o <= dma_rdata_i; obi_err_o <= dma_err_i;
                pending <= '0';
              end if;
          end case;
        end if;
      end if;
    end if;
  end process;

end architecture;
