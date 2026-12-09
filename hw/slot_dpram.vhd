-- "Active slot" memory -- the attack target. Dual-port:
--   OBI port   : the CPU (via obi_decoder's SLOT leg) reads/writes it as
--                normal memory -- this is what the committed firmware image
--                (and the journal) actually live in.
--   AXI4 port  : the DMA-attacker's write channel, ALREADY MEDIATED by
--                iopu_axi_guard (this entity is the guard's S port / memory
--                side -- allowed writes arrive here, denied ones never do).
-- A real per-beat address-incrementing INCR-burst write slave (unlike the
-- single-register observation model in tb_iopu_guard's TB memory): each W
-- beat lands at BASE+4*beat so a multi-beat DMA attack actually corrupts the
-- expected words, and the CPU-side OBI port can read back the corruption.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity slot_dpram is
  generic (
    DEPTH_WORDS : natural := 1024;   -- 4 KiB
    ID_WIDTH    : natural := 4
  );
  port (
    ACLK    : in  std_logic;
    ARESETN : in  std_logic;

    -- OBI port (CPU, via obi_decoder)
    obi_req_i    : in  std_logic;
    obi_gnt_o    : out std_logic;
    obi_addr_i   : in  std_logic_vector(31 downto 0);
    obi_we_i     : in  std_logic;
    obi_be_i     : in  std_logic_vector(3 downto 0);
    obi_wdata_i  : in  std_logic_vector(31 downto 0);
    obi_rvalid_o : out std_logic;
    obi_rdata_o  : out std_logic_vector(31 downto 0);
    obi_err_o    : out std_logic;

    -- AXI4 write-only slave port (guard's S port)
    S_AWADDR  : in  std_logic_vector(31 downto 0);
    S_AWID    : in  std_logic_vector(ID_WIDTH-1 downto 0);
    S_AWLEN   : in  std_logic_vector(7 downto 0);
    S_AWVALID : in  std_logic;
    S_AWREADY : out std_logic;
    S_WDATA   : in  std_logic_vector(31 downto 0);
    S_WSTRB   : in  std_logic_vector(3 downto 0);
    S_WLAST   : in  std_logic;
    S_WVALID  : in  std_logic;
    S_WREADY  : out std_logic;
    S_BID     : out std_logic_vector(ID_WIDTH-1 downto 0);
    S_BRESP   : out std_logic_vector(1 downto 0);
    S_BVALID  : out std_logic;
    S_BREADY  : in  std_logic
  );
end entity;

architecture rtl of slot_dpram is
  -- Four dp_byte_ram lanes -- see that file for why (a fused we/byte-enable
  -- expression inside a shared-variable process defeated Vivado's RAM
  -- inference here, "Synth 8-2914 Unsupported RAM template"). The OBI port
  -- (port A) and the AXI write FSM (port B) are the two true-dual-port sides;
  -- byte-enable combination and the AXI beat FSM stay ordinary glue around
  -- the plain-template lane RAMs.
  function widx(a : std_logic_vector(31 downto 0)) return natural is
  begin
    return to_integer(unsigned(a(31 downto 2))) mod DEPTH_WORDS;
  end function;

  signal a_idx : natural range 0 to DEPTH_WORDS-1;
  signal a_we_byte : std_logic_vector(3 downto 0);
  signal a_dout : std_logic_vector(31 downto 0);

  signal b_idx : natural range 0 to DEPTH_WORDS-1;
  signal b_we_byte : std_logic_vector(3 downto 0);
  signal b_dout : std_logic_vector(31 downto 0);   -- unused (write-only port)

  constant RESP_OKAY : std_logic_vector(1 downto 0) := "00";

  type st_t is (W_IDLE, W_DATA, W_RESP);
  signal state    : st_t := W_IDLE;
  signal cur_addr : std_logic_vector(31 downto 0) := (others => '0');
  signal id_q     : std_logic_vector(ID_WIDTH-1 downto 0) := (others => '0');
  signal w_beat_accept : std_logic;

  signal awready_i, wready_i, bvalid_i : std_logic := '0';
begin

  ----------------------------------------------------------------------------
  -- OBI port (port A of the lane RAMs)
  ----------------------------------------------------------------------------
  obi_gnt_o <= obi_req_i;
  obi_err_o <= '0';
  obi_rdata_o <= a_dout;

  a_idx <= widx(obi_addr_i);
  a_we_byte <= obi_be_i and (3 downto 0 => (obi_req_i and obi_we_i));

  process(ACLK)
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        obi_rvalid_o <= '0';
      else
        obi_rvalid_o <= obi_req_i;
      end if;
    end if;
  end process;

  ----------------------------------------------------------------------------
  -- lane RAMs (port B driven by the AXI write FSM below)
  ----------------------------------------------------------------------------
  b_idx <= widx(cur_addr);
  w_beat_accept <= '1' when (state = W_DATA and S_WVALID = '1' and wready_i = '1') else '0';
  b_we_byte <= S_WSTRB and (3 downto 0 => w_beat_accept);

  gen_lanes : for k in 0 to 3 generate
    u_lane : entity work.dp_byte_ram
      generic map (DEPTH_WORDS => DEPTH_WORDS)
      port map (
        clk    => ACLK,
        a_we   => a_we_byte(k), a_addr => a_idx,
        a_din  => obi_wdata_i(8*k+7 downto 8*k), a_dout => a_dout(8*k+7 downto 8*k),
        b_we   => b_we_byte(k), b_addr => b_idx,
        b_din  => S_WDATA(8*k+7 downto 8*k), b_dout => b_dout(8*k+7 downto 8*k)
      );
  end generate;

  ----------------------------------------------------------------------------
  -- AXI4 write-only slave: real INCR-burst store, address increments 4B/beat
  ----------------------------------------------------------------------------
  S_AWREADY <= awready_i;
  S_WREADY  <= wready_i;
  S_BVALID  <= bvalid_i;
  S_BRESP   <= RESP_OKAY;
  S_BID     <= id_q;

  axi_proc : process(ACLK)
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        state <= W_IDLE;
        awready_i <= '0'; wready_i <= '0'; bvalid_i <= '0';
      else
        case state is
          when W_IDLE =>
            awready_i <= '1';
            if S_AWVALID = '1' and awready_i = '1' then
              cur_addr <= S_AWADDR;
              id_q     <= S_AWID;
              awready_i <= '0';
              wready_i  <= '1';
              state     <= W_DATA;
            end if;

          when W_DATA =>
            if S_WVALID = '1' and wready_i = '1' then
              -- the actual byte store happens combinationally via
              -- b_we_byte/b_idx above (w_beat_accept), same cycle
              cur_addr <= std_logic_vector(unsigned(cur_addr) + 4);
              if S_WLAST = '1' then
                wready_i <= '0';
                bvalid_i <= '1';
                state    <= W_RESP;
              end if;
            end if;

          when W_RESP =>
            if S_BREADY = '1' then
              bvalid_i <= '0';
              state    <= W_IDLE;
            end if;
        end case;
      end if;
    end if;
  end process;

end architecture;
