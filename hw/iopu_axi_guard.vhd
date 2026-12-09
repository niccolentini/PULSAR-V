-- PULSAR-V IOPU AXI write-channel guard.
--
-- Sits on a DMA master's AXI4 WRITE path between the master (M port) and memory
-- (S port). For each write transaction it asks the IOPU (CHK port) whether the
-- address is DMA-writable:
--   allow -> the AW/W/B channels pass through transparently (guard is invisible)
--   deny  -> AW is absorbed, W beats are sunk (never reach memory), and B is
--            answered with DECERR. The corrupt data never lands.
--
-- Reads bypass this guard (the modeled attack is a post-commit write); wire the
-- master's read channel straight to memory in the block design.
--
-- Simplifications (prototype): one outstanding write at a time; decision taken
-- on AWADDR (a burst is assumed not to straddle a protection boundary — true for
-- our 4 KiB NAPOT regions). awsize/awburst/awcache pass through untouched.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity iopu_axi_guard is
  generic (
    ADDR_WIDTH : natural := 32;
    DATA_WIDTH : natural := 32;
    ID_WIDTH   : natural := 4
  );
  port (
    ACLK    : in  std_logic;
    ARESETN : in  std_logic;

    -- M port: faces the DMA master (this block is a slave here)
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

    -- S port: faces memory (this block is a master here)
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
    S_BREADY  : out std_logic;

    -- IOPU check port
    CHK_ADDR  : out std_logic_vector(31 downto 0);
    CHK_WE    : out std_logic;
    CHK_VALID : out std_logic;
    CHK_ALLOW : in  std_logic
  );
end entity;

architecture rtl of iopu_axi_guard is
  type state_t is (D_IDLE, D_DATA, D_RESP);
  signal state : state_t := D_IDLE;
  signal bid_q : std_logic_vector(ID_WIDTH-1 downto 0) := (others=>'0');

  constant RESP_OKAY   : std_logic_vector(1 downto 0) := "00";
  constant RESP_DECERR : std_logic_vector(1 downto 0) := "11";

  signal is_deny : std_logic;
begin
  -- ask the IOPU about the current write address
  CHK_ADDR  <= M_AWADDR;
  CHK_WE    <= '1';
  CHK_VALID <= M_AWVALID;
  is_deny   <= '1' when (state = D_IDLE and M_AWVALID = '1' and CHK_ALLOW = '0')
                    else '0';

  -- address/data payload always wired through (only VALID/READY/B are gated)
  S_AWADDR <= M_AWADDR;
  S_AWID   <= M_AWID;
  S_AWLEN  <= M_AWLEN;
  S_WDATA  <= M_WDATA;
  S_WSTRB  <= M_WSTRB;
  S_WLAST  <= M_WLAST;

  ----------------------------------------------------------------------------
  -- channel muxing
  ----------------------------------------------------------------------------
  comb : process(all)
  begin
    -- defaults = transparent passthrough (the allow path)
    S_AWVALID <= '0';
    M_AWREADY <= '0';
    S_WVALID  <= '0';
    M_WREADY  <= '0';
    M_BVALID  <= '0';
    M_BRESP   <= RESP_OKAY;
    M_BID     <= S_BID;
    S_BREADY  <= '0';

    case state is
      when D_IDLE =>
        if is_deny = '1' then
          -- absorb AW, start sinking W
          M_AWREADY <= '1';
          M_WREADY  <= '1';
        else
          -- allow: transparent AW + W + B
          S_AWVALID <= M_AWVALID;
          M_AWREADY <= S_AWREADY;
          S_WVALID  <= M_WVALID;
          M_WREADY  <= S_WREADY;
          M_BVALID  <= S_BVALID;
          M_BRESP   <= S_BRESP;
          M_BID     <= S_BID;
          S_BREADY  <= M_BREADY;
        end if;

      when D_DATA =>
        -- keep sinking denied write beats; nothing reaches S
        M_WREADY <= '1';

      when D_RESP =>
        -- emit the DECERR response for the denied write
        M_BVALID <= '1';
        M_BRESP  <= RESP_DECERR;
        M_BID    <= bid_q;
    end case;
  end process;

  ----------------------------------------------------------------------------
  -- deny-path FSM
  ----------------------------------------------------------------------------
  seq : process(ACLK)
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        state <= D_IDLE;
        bid_q <= (others=>'0');
      else
        case state is
          when D_IDLE =>
            if is_deny = '1' then
              bid_q <= M_AWID;
              -- if the (single) last beat is presented with AW, it is sunk now
              if M_WVALID = '1' and M_WLAST = '1' then
                state <= D_RESP;
              else
                state <= D_DATA;
              end if;
            end if;

          when D_DATA =>
            if M_WVALID = '1' and M_WLAST = '1' then
              state <= D_RESP;
            end if;

          when D_RESP =>
            if M_BREADY = '1' then
              state <= D_IDLE;
            end if;
        end case;
      end if;
    end if;
  end process;

end architecture;
