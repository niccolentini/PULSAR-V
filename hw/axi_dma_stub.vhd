-- Minimal attacker DMA master for the SoC connectivity/overhead build.
--
-- Firmware programs DST_ADDR/LEN over AXI-Lite, sets GO, and this block
-- issues an AXI4 INCR write burst (fixed corrupting pattern) at that address
-- through its M port -- which the block design wires through
-- iopu_axi_guard before it can reach slot_dpram. Same role as the real
-- Xilinx AXI CDMA IP used in the QEMU-adjacent bring-up plan
-- but hand-rolled so its interface is exactly known here, headless, without
-- depending on a specific IP version's generated port names. Board day can
-- substitute real CDMA for this stub without touching the guard, decoder, or
-- IOPU -- same AXI4 master contract.
--
-- Register map (byte offset):
--   0x00 DST_ADDR (RW)
--   0x04 LEN      (RW) -- bytes, rounded down to a multiple of 4, min 4,
--                          capped at MAX_BEATS*4
--   0x08 CTRL     (W ) -- bit0 GO (pulses the start; ignored while busy)
--   0x0C STATUS   (RO) -- bit0 BUSY, bit1 DONE, bit2 ERROR (all cleared by
--                         the next GO). ERROR latches a non-OKAY BRESP, i.e.
--                         the DECERR iopu_axi_guard returns when it blocks a
--                         write -- so firmware can report "the guard stopped
--                         me" directly, the way a real CDMA latches DecErr,
--                         instead of only inferring it from a memory readback.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity axi_dma_stub is
  generic (
    ID_WIDTH   : natural := 4;
    MAX_BEATS  : natural := 64
  );
  port (
    ACLK    : in  std_logic;
    ARESETN : in  std_logic;

    -- AXI4-Lite control slave (CPU-facing, via obi_axil_bridge)
    S_AWADDR  : in  std_logic_vector(7 downto 0);
    S_AWVALID : in  std_logic;
    S_AWREADY : out std_logic;
    S_WDATA   : in  std_logic_vector(31 downto 0);
    S_WSTRB   : in  std_logic_vector(3 downto 0);
    S_WVALID  : in  std_logic;
    S_WREADY  : out std_logic;
    S_BRESP   : out std_logic_vector(1 downto 0);
    S_BVALID  : out std_logic;
    S_BREADY  : in  std_logic;
    S_ARADDR  : in  std_logic_vector(7 downto 0);
    S_ARVALID : in  std_logic;
    S_ARREADY : out std_logic;
    S_RDATA   : out std_logic_vector(31 downto 0);
    S_RRESP   : out std_logic_vector(1 downto 0);
    S_RVALID  : out std_logic;
    S_RREADY  : in  std_logic;

    -- AXI4 write master (attacker), goes through iopu_axi_guard
    M_AWADDR  : out std_logic_vector(31 downto 0);
    M_AWID    : out std_logic_vector(ID_WIDTH-1 downto 0);
    M_AWLEN   : out std_logic_vector(7 downto 0);
    M_AWVALID : out std_logic;
    M_AWREADY : in  std_logic;
    M_WDATA   : out std_logic_vector(31 downto 0);
    M_WSTRB   : out std_logic_vector(3 downto 0);
    M_WLAST   : out std_logic;
    M_WVALID  : out std_logic;
    M_WREADY  : in  std_logic;
    M_BID     : in  std_logic_vector(ID_WIDTH-1 downto 0);
    M_BRESP   : in  std_logic_vector(1 downto 0);
    M_BVALID  : in  std_logic;
    M_BREADY  : out std_logic
  );
end entity;

architecture rtl of axi_dma_stub is
  constant CORRUPT_PATTERN : std_logic_vector(31 downto 0) := x"DEADBEEF";

  signal dst_addr : std_logic_vector(31 downto 0) := (others => '0');
  signal len_reg  : std_logic_vector(31 downto 0) := (others => '0');
  signal busy, done : std_logic := '0';
  signal err_q : std_logic := '0';        -- latched non-OKAY BRESP (guard DECERR)
  signal go_pulse : std_logic := '0';

  type dma_st_t is (D_IDLE, D_AW, D_W, D_B);
  signal dst   : dma_st_t := D_IDLE;
  signal beats_left : unsigned(7 downto 0) := (others => '0');
  signal awaddr_q : std_logic_vector(31 downto 0) := (others => '0');

  -- AXI-Lite ctrl slave handshake
  signal awready_i, wready_i, bvalid_i : std_logic := '0';
  signal arready_i, rvalid_i : std_logic := '0';
  signal rdata_i : std_logic_vector(31 downto 0) := (others => '0');
begin

  ----------------------------------------------------------------------------
  -- AXI4-Lite control slave
  ----------------------------------------------------------------------------
  S_AWREADY <= awready_i;
  S_WREADY  <= wready_i;
  S_BVALID  <= bvalid_i;
  S_BRESP   <= "00";
  S_ARREADY <= arready_i;
  S_RVALID  <= rvalid_i;
  S_RDATA   <= rdata_i;
  S_RRESP   <= "00";

  ctrl_write : process(ACLK)
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        awready_i <= '0'; wready_i <= '0'; bvalid_i <= '0';
        dst_addr <= (others => '0'); len_reg <= (others => '0');
        go_pulse <= '0';
      else
        go_pulse <= '0';
        if awready_i = '0' and S_AWVALID = '1' and S_WVALID = '1' then
          awready_i <= '1'; wready_i <= '1';
          case S_AWADDR(3 downto 2) is
            when "00" => dst_addr <= S_WDATA;
            when "01" => len_reg  <= S_WDATA;
            when "10" =>
              if S_WDATA(0) = '1' and busy = '0' then go_pulse <= '1'; end if;
            when others => null;
          end case;
          bvalid_i <= '1';
        else
          awready_i <= '0'; wready_i <= '0';
          if bvalid_i = '1' and S_BREADY = '1' then bvalid_i <= '0'; end if;
        end if;
      end if;
    end if;
  end process;

  ctrl_read : process(ACLK)
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        arready_i <= '0'; rvalid_i <= '0'; rdata_i <= (others => '0');
      else
        if arready_i = '0' and S_ARVALID = '1' then
          arready_i <= '1';
          case S_ARADDR(3 downto 2) is
            when "00" => rdata_i <= dst_addr;
            when "01" => rdata_i <= len_reg;
            when "11" => rdata_i <= (2 => err_q, 1 => done, 0 => busy, others => '0');
            when others => rdata_i <= (others => '0');
          end case;
          rvalid_i <= '1';
        else
          arready_i <= '0';
          if rvalid_i = '1' and S_RREADY = '1' then rvalid_i <= '0'; end if;
        end if;
      end if;
    end if;
  end process;

  ----------------------------------------------------------------------------
  -- AXI4 write-master burst engine
  ----------------------------------------------------------------------------
  M_AWADDR <= awaddr_q;
  M_AWID   <= (others => '0');
  M_AWLEN  <= std_logic_vector(to_unsigned(0, 8)) when dst = D_IDLE else
              std_logic_vector(resize(beats_left, 8));  -- informational only after latch below
  M_WDATA  <= CORRUPT_PATTERN;
  M_WSTRB  <= (others => '1');

  dma_proc : process(ACLK)
    variable nbeats : unsigned(9 downto 0);
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        dst <= D_IDLE; busy <= '0'; done <= '0'; err_q <= '0';
        M_AWVALID <= '0'; M_WVALID <= '0'; M_WLAST <= '0'; M_BREADY <= '0';
        beats_left <= (others => '0'); awaddr_q <= (others => '0');
      else
        case dst is
          when D_IDLE =>
            M_AWVALID <= '0'; M_WVALID <= '0'; M_WLAST <= '0'; M_BREADY <= '0';
            if go_pulse = '1' then
              nbeats := resize(unsigned(len_reg(9 downto 2)), 10);  -- bytes/4
              if nbeats = 0 then nbeats := to_unsigned(1, 10); end if;
              if nbeats > to_unsigned(MAX_BEATS, 10) then nbeats := to_unsigned(MAX_BEATS, 10); end if;
              beats_left <= resize(nbeats - 1, 8);   -- AWLEN encoding (beats-1)
              awaddr_q   <= dst_addr;
              busy <= '1'; done <= '0'; err_q <= '0';   -- GO clears prior status
              M_AWVALID <= '1';
              dst <= D_AW;
            end if;

          when D_AW =>
            M_AWVALID <= '1';
            if M_AWREADY = '1' then
              M_AWVALID <= '0';
              M_WVALID  <= '1';
              M_WLAST   <= '1' when beats_left = 0 else '0';
              dst <= D_W;
            end if;

          when D_W =>
            M_WVALID <= '1';
            if M_WREADY = '1' then
              if beats_left = 0 then
                M_WVALID <= '0'; M_WLAST <= '0';
                M_BREADY <= '1';
                dst <= D_B;
              else
                beats_left <= beats_left - 1;
                awaddr_q   <= std_logic_vector(unsigned(awaddr_q) + 4);
                M_WLAST    <= '1' when beats_left = 1 else '0';
              end if;
            end if;

          when D_B =>
            if M_BVALID = '1' then
              M_BREADY <= '0';
              -- OKAY = "00"; anything else (the guard's DECERR = "11", or a
              -- slave error) means the write did not land
              if M_BRESP /= "00" then
                err_q <= '1';
              end if;
              busy <= '0'; done <= '1';
              dst <= D_IDLE;
            end if;
        end case;
      end if;
    end if;
  end process;

end architecture;
