-- PS-side attacker port: adapts the Zynq PS's M_AXI_HPM0_LPD master onto the
-- IOPU-guarded path into the active slot.
--
-- The bus master performing the corrupting write is the platform's ARM
-- application processor (directly, or through the PS DMA engine): a master
-- that is external to the attested device, that the attested firmware never
-- programs, and that CPU PMP cannot mediate. The attested CV32E40S only
-- observes the result afterwards. This is the threat model: a second master
-- reaches update-critical memory, and only the I/O-side mediation policy,
-- attested and bound to the commit, can rule it out.
--
-- Address remapping: the PS sees the PL through its own window. Every write
-- that arrives here is remapped into the active-slot region
-- (SLOT_BASE | addr[11:0]) before being offered to the guard, so one IOPU
-- region description covers both masters and the CPU and the PS agree on what
-- "the active slot" means.
--
-- Read channel: terminated locally, returning zeros with OKAY. Reads are NOT
-- forwarded (the guard mediates writes only -- see hw/iopu_axi_guard.vhd), and
-- an unanswered read would hang the ARM, which is far worse than answering it.
-- Burst reads are honoured beat-for-beat so ARLEN>0 cannot wedge the bus.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity ps_axi_attacker is
  generic (
    ID_WIDTH  : natural := 16;                       -- PS M_AXI_HPM0_LPD is 16
    SLOT_BASE : std_logic_vector(31 downto 0) := x"C0000000";
    SLOT_ADDR_BITS : natural := 12                   -- 4 KiB active slot
  );
  port (
    ACLK    : in  std_logic;
    ARESETN : in  std_logic;

    -- AXI4 slave, faces the PS master
    S_AWID    : in  std_logic_vector(ID_WIDTH-1 downto 0);
    S_AWADDR  : in  std_logic_vector(39 downto 0);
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
    S_BREADY  : in  std_logic;
    S_ARID    : in  std_logic_vector(ID_WIDTH-1 downto 0);
    S_ARADDR  : in  std_logic_vector(39 downto 0);
    S_ARLEN   : in  std_logic_vector(7 downto 0);
    S_ARVALID : in  std_logic;
    S_ARREADY : out std_logic;
    S_RID     : out std_logic_vector(ID_WIDTH-1 downto 0);
    S_RDATA   : out std_logic_vector(31 downto 0);
    S_RRESP   : out std_logic_vector(1 downto 0);
    S_RLAST   : out std_logic;
    S_RVALID  : out std_logic;
    S_RREADY  : in  std_logic;

    -- master side, faces iopu_axi_guard's M port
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
    M_BREADY  : out std_logic;

    -- sticky observation bit: a PS write was seen (bring-up aid, drives an LED)
    ps_write_seen_o : out std_logic
  );
end entity;

architecture rtl of ps_axi_attacker is
  type rd_state_t is (R_IDLE, R_DATA);
  signal rstate : rd_state_t := R_IDLE;
  signal rbeats : unsigned(7 downto 0) := (others => '0');
  signal rid_q  : std_logic_vector(ID_WIDTH-1 downto 0) := (others => '0');
  signal arready_i, rvalid_i, rlast_i : std_logic := '0';

  signal seen : std_logic := '0';
begin
  ----------------------------------------------------------------------------
  -- Write path: transparent to the guard, with the address remapped into the
  -- active-slot region so one IOPU region covers CPU and PS alike.
  ----------------------------------------------------------------------------
  M_AWADDR  <= SLOT_BASE(31 downto SLOT_ADDR_BITS)
               & S_AWADDR(SLOT_ADDR_BITS-1 downto 0);
  M_AWID    <= S_AWID;
  M_AWLEN   <= S_AWLEN;
  M_AWVALID <= S_AWVALID;
  S_AWREADY <= M_AWREADY;

  M_WDATA  <= S_WDATA;
  M_WSTRB  <= S_WSTRB;
  M_WLAST  <= S_WLAST;
  M_WVALID <= S_WVALID;
  S_WREADY <= M_WREADY;

  S_BID    <= M_BID;
  S_BRESP  <= M_BRESP;          -- the guard's DECERR reaches the ARM unchanged
  S_BVALID <= M_BVALID;
  M_BREADY <= S_BREADY;

  ps_write_seen_o <= seen;

  seen_proc : process(ACLK)
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        seen <= '0';
      elsif S_AWVALID = '1' and M_AWREADY = '1' then
        seen <= '1';                                  -- sticky until reset
      end if;
    end if;
  end process;

  ----------------------------------------------------------------------------
  -- Read path: answered locally with zeros. Never forwarded, never left
  -- dangling -- an unanswered read would hang the ARM.
  ----------------------------------------------------------------------------
  S_ARREADY <= arready_i;
  S_RVALID  <= rvalid_i;
  S_RLAST   <= rlast_i;
  S_RID     <= rid_q;
  S_RDATA   <= (others => '0');
  S_RRESP   <= "00";                                  -- OKAY

  rd_proc : process(ACLK)
  begin
    if rising_edge(ACLK) then
      if ARESETN = '0' then
        rstate <= R_IDLE; arready_i <= '0'; rvalid_i <= '0'; rlast_i <= '0';
        rbeats <= (others => '0');
      else
        case rstate is
          when R_IDLE =>
            rvalid_i <= '0'; rlast_i <= '0';
            arready_i <= '1';
            if S_ARVALID = '1' and arready_i = '1' then
              rid_q     <= S_ARID;
              rbeats    <= unsigned(S_ARLEN);         -- beats-1
              arready_i <= '0';
              rvalid_i  <= '1';
              rlast_i   <= '1' when S_ARLEN = x"00" else '0';
              rstate    <= R_DATA;
            end if;

          when R_DATA =>
            if S_RREADY = '1' then
              if rbeats = 0 then
                rvalid_i <= '0'; rlast_i <= '0';
                rstate   <= R_IDLE;
              else
                rbeats  <= rbeats - 1;
                rlast_i <= '1' when rbeats = 1 else '0';
              end if;
            end if;
        end case;
      end if;
    end if;
  end process;

end architecture;
