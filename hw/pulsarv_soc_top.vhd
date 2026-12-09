-- PULSAR-V full SoC top -- CV32E40S + address decode + IOPU/guard + DMA
-- attacker + slot/RAM memories, composed for a headless Vivado OOC synth
-- attempt (real utilization/timing for the WHOLE SoC, not just the IOPU add).
--
-- CV32E40S is instantiated via a VHDL component matching cv32e40s_core's SV
-- port list exactly (rtl/cv32e40s_core.sv) -- Vivado mixed-language binds it
-- structurally when both the VHDL and the core's SV sources are read into
-- the same synthesis run (see synth_soc.tcl). All parameters left at their
-- RTL defaults, mirroring the already-validated core-only synth
-- (synth_core.tcl) -- this run is about SoC-level
-- connectivity + area/timing, not re-deriving the PMP/ePMP story (already
-- proven in the QEMU/ISS sim spine).
--
-- OBI "secure" (parity/achk/rchk) signals: only meaningful when the core's
-- internal SECURE parameter is set (default 0, not overridden here), so they
-- are tied to the conventional inverted-parity / zero values the core itself
-- uses for its own reqpar (see cv32e40s_data_obi_interface.sv,
-- `s_req.reqpar = !s_req.req`) -- driven so as not to leave inputs floating,
-- not checked by anything downstream in this build.
--
-- Address map:
--   RAM   0x0000_0000  UART 0x4060_0000  IOPU 0x4000_0000
--   DMA   0x4040_0000  SLOT 0xC000_0000

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity pulsarv_soc_top is
  port (
    ACLK    : in  std_logic;
    ARESETN : in  std_logic;

    -- Observation-only outputs: an OOC top with NO outputs gives Vivado's
    -- optimizer nothing to keep, and it sweeps the whole design away (a real
    -- failure mode hit here: "0 errors" but 0 LUTs/0 BRAM used). d_rdata sits
    -- downstream of every peripheral's read mux (RAM/SLOT/UART/IOPU/DMA) and
    -- i_rdata downstream of the instruction memory driven by the core's PC/
    -- decode logic, so exposing just these keeps the whole design reachable
    -- -- including the guard/IOPU/DMA write path, since a memory whose read
    -- port is observable can never have its write-side fan-in pruned.
    DBG_DATA_RDATA  : out std_logic_vector(31 downto 0);
    DBG_INSTR_RDATA : out std_logic_vector(31 downto 0);
    DBG_PC          : out std_logic_vector(31 downto 0);
    DBG_MCYCLE      : out std_logic_vector(63 downto 0)
  );
end entity;

architecture rtl of pulsarv_soc_top is

  component cv32e40s_core is
    port (
      clk_i    : in  std_logic;
      rst_ni   : in  std_logic;
      scan_cg_en_i : in std_logic;

      boot_addr_i          : in std_logic_vector(31 downto 0);
      dm_exception_addr_i  : in std_logic_vector(31 downto 0);
      dm_halt_addr_i       : in std_logic_vector(31 downto 0);
      mhartid_i             : in std_logic_vector(31 downto 0);
      mimpid_patch_i         : in std_logic_vector(3 downto 0);
      mtvec_addr_i           : in std_logic_vector(31 downto 0);

      instr_req_o     : out std_logic;
      instr_gnt_i     : in  std_logic;
      instr_rvalid_i  : in  std_logic;
      instr_addr_o    : out std_logic_vector(31 downto 0);
      instr_memtype_o : out std_logic_vector(1 downto 0);
      instr_prot_o    : out std_logic_vector(2 downto 0);
      instr_dbg_o     : out std_logic;
      instr_rdata_i   : in  std_logic_vector(31 downto 0);
      instr_err_i     : in  std_logic;

      instr_reqpar_o    : out std_logic;
      instr_gntpar_i    : in  std_logic;
      instr_rvalidpar_i : in  std_logic;
      instr_achk_o      : out std_logic_vector(12 downto 0);
      instr_rchk_i      : in  std_logic_vector(4 downto 0);

      data_req_o     : out std_logic;
      data_gnt_i     : in  std_logic;
      data_rvalid_i  : in  std_logic;
      data_addr_o    : out std_logic_vector(31 downto 0);
      data_be_o      : out std_logic_vector(3 downto 0);
      data_we_o      : out std_logic;
      data_wdata_o   : out std_logic_vector(31 downto 0);
      data_memtype_o : out std_logic_vector(1 downto 0);
      data_prot_o    : out std_logic_vector(2 downto 0);
      data_dbg_o     : out std_logic;
      data_rdata_i   : in  std_logic_vector(31 downto 0);
      data_err_i     : in  std_logic;

      data_reqpar_o    : out std_logic;
      data_gntpar_i    : in  std_logic;
      data_rvalidpar_i : in  std_logic;
      data_achk_o      : out std_logic_vector(12 downto 0);
      data_rchk_i      : in  std_logic_vector(4 downto 0);

      mcycle_o : out std_logic_vector(63 downto 0);

      irq_i : in std_logic_vector(31 downto 0);
      wu_wfe_i : in std_logic;

      clic_irq_i       : in std_logic;
      clic_irq_id_i    : in std_logic_vector(4 downto 0);
      clic_irq_level_i : in std_logic_vector(7 downto 0);
      clic_irq_priv_i  : in std_logic_vector(1 downto 0);
      clic_irq_shv_i   : in std_logic;

      fencei_flush_req_o : out std_logic;
      fencei_flush_ack_i : in  std_logic;

      alert_minor_o : out std_logic;
      alert_major_o : out std_logic;

      debug_req_i        : in  std_logic;
      debug_havereset_o  : out std_logic;
      debug_running_o    : out std_logic;
      debug_halted_o     : out std_logic;
      debug_pc_valid_o   : out std_logic;
      debug_pc_o         : out std_logic_vector(31 downto 0);

      fetch_enable_i : in  std_logic;
      core_sleep_o   : out std_logic
    );
  end component;

  signal clk : std_logic;
  signal rst_n : std_logic;

  -- instruction OBI (core <-> unified_bram port A)
  signal i_req, i_gnt, i_rvalid, i_err : std_logic;
  signal i_addr, i_rdata : std_logic_vector(31 downto 0);

  -- data OBI (core <-> obi_decoder)
  signal d_req, d_gnt, d_rvalid, d_err, d_we : std_logic;
  signal d_addr, d_wdata, d_rdata : std_logic_vector(31 downto 0);
  signal d_be : std_logic_vector(3 downto 0);

  -- decoder <-> RAM (unified_bram port B)
  signal ram_req, ram_gnt, ram_rvalid, ram_err : std_logic;
  signal ram_rdata : std_logic_vector(31 downto 0);

  -- decoder <-> SLOT (slot_dpram OBI port)
  signal slot_req, slot_gnt, slot_rvalid, slot_err : std_logic;
  signal slot_rdata : std_logic_vector(31 downto 0);

  -- decoder <-> per-peripheral OBI (bridge inputs)
  signal uart_req, uart_gnt, uart_rvalid, uart_err : std_logic;
  signal uart_rdata : std_logic_vector(31 downto 0);
  signal iopu_req, iopu_gnt, iopu_rvalid, iopu_err : std_logic;
  signal iopu_rdata : std_logic_vector(31 downto 0);
  signal cdma_req, cdma_gnt, cdma_rvalid, cdma_err : std_logic;
  signal cdma_rdata : std_logic_vector(31 downto 0);

  signal slv_addr, slv_wdata : std_logic_vector(31 downto 0);
  signal slv_we : std_logic;
  signal slv_be : std_logic_vector(3 downto 0);

  -- bridge -> UART AXI-Lite (4-bit addr)
  signal u_awaddr, u_araddr : std_logic_vector(3 downto 0);
  signal u_awvalid, u_awready, u_wvalid, u_wready, u_bvalid, u_bready : std_logic;
  signal u_arvalid, u_arready, u_rvalid, u_rready : std_logic;
  signal u_wdata, u_rdata : std_logic_vector(31 downto 0);
  signal u_wstrb : std_logic_vector(3 downto 0);
  signal u_bresp, u_rresp : std_logic_vector(1 downto 0);

  -- bridge -> IOPU AXI-Lite (8-bit addr)
  signal p_awaddr, p_araddr : std_logic_vector(7 downto 0);
  signal p_awvalid, p_awready, p_wvalid, p_wready, p_bvalid, p_bready : std_logic;
  signal p_arvalid, p_arready, p_rvalid, p_rready : std_logic;
  signal p_wdata, p_rdata : std_logic_vector(31 downto 0);
  signal p_wstrb : std_logic_vector(3 downto 0);
  signal p_bresp, p_rresp : std_logic_vector(1 downto 0);

  -- bridge -> DMA-ctrl AXI-Lite (8-bit addr)
  signal q_awaddr, q_araddr : std_logic_vector(7 downto 0);
  signal q_awvalid, q_awready, q_wvalid, q_wready, q_bvalid, q_bready : std_logic;
  signal q_arvalid, q_arready, q_rvalid, q_rready : std_logic;
  signal q_wdata, q_rdata : std_logic_vector(31 downto 0);
  signal q_wstrb : std_logic_vector(3 downto 0);
  signal q_bresp, q_rresp : std_logic_vector(1 downto 0);

  -- IOPU check port <-> guard
  signal chk_addr : std_logic_vector(31 downto 0);
  signal chk_we, chk_valid, chk_allow : std_logic;

  -- attacker DMA M port -> guard M port
  signal m_awaddr : std_logic_vector(31 downto 0);
  signal m_awid   : std_logic_vector(3 downto 0);
  signal m_awlen  : std_logic_vector(7 downto 0);
  signal m_awvalid, m_awready : std_logic;
  signal m_wdata  : std_logic_vector(31 downto 0);
  signal m_wstrb  : std_logic_vector(3 downto 0);
  signal m_wlast, m_wvalid, m_wready : std_logic;
  signal m_bid    : std_logic_vector(3 downto 0);
  signal m_bresp  : std_logic_vector(1 downto 0);
  signal m_bvalid, m_bready : std_logic;

  -- guard S port -> slot_dpram AXI4 port
  signal s_awaddr : std_logic_vector(31 downto 0);
  signal s_awid   : std_logic_vector(3 downto 0);
  signal s_awlen  : std_logic_vector(7 downto 0);
  signal s_awvalid, s_awready : std_logic;
  signal s_wdata  : std_logic_vector(31 downto 0);
  signal s_wstrb  : std_logic_vector(3 downto 0);
  signal s_wlast, s_wvalid, s_wready : std_logic;
  signal s_bid    : std_logic_vector(3 downto 0);
  signal s_bresp  : std_logic_vector(1 downto 0);
  signal s_bvalid, s_bready : std_logic;

  signal dbg_pc_sig : std_logic_vector(31 downto 0);
  signal mcycle_sig : std_logic_vector(63 downto 0);

begin
  DBG_DATA_RDATA  <= d_rdata;
  DBG_INSTR_RDATA <= i_rdata;
  DBG_PC          <= dbg_pc_sig;
  DBG_MCYCLE      <= mcycle_sig;
  clk   <= ACLK;
  rst_n <= ARESETN;

  ------------------------------------------------------------------------
  -- CV32E40S core
  ------------------------------------------------------------------------
  u_core : cv32e40s_core
    port map (
      clk_i => clk, rst_ni => rst_n, scan_cg_en_i => '0',
      boot_addr_i => x"00000000", dm_exception_addr_i => x"00000000",
      dm_halt_addr_i => x"00000000", mhartid_i => x"00000000",
      mimpid_patch_i => "0000", mtvec_addr_i => x"00000000",

      instr_req_o => i_req, instr_gnt_i => i_gnt, instr_rvalid_i => i_rvalid,
      instr_addr_o => i_addr, instr_memtype_o => open, instr_prot_o => open,
      instr_dbg_o => open, instr_rdata_i => i_rdata, instr_err_i => i_err,
      instr_reqpar_o => open, instr_gntpar_i => not i_gnt,
      instr_rvalidpar_i => not i_rvalid, instr_achk_o => open,
      instr_rchk_i => "00000",

      data_req_o => d_req, data_gnt_i => d_gnt, data_rvalid_i => d_rvalid,
      data_addr_o => d_addr, data_be_o => d_be, data_we_o => d_we,
      data_wdata_o => d_wdata, data_memtype_o => open, data_prot_o => open,
      data_dbg_o => open, data_rdata_i => d_rdata, data_err_i => d_err,
      data_reqpar_o => open, data_gntpar_i => not d_gnt,
      data_rvalidpar_i => not d_rvalid, data_achk_o => open,
      data_rchk_i => "00000",

      mcycle_o => mcycle_sig,
      irq_i => (others => '0'), wu_wfe_i => '0',
      clic_irq_i => '0', clic_irq_id_i => (others => '0'),
      clic_irq_level_i => (others => '0'), clic_irq_priv_i => (others => '0'),
      clic_irq_shv_i => '0',
      fencei_flush_req_o => open, fencei_flush_ack_i => '1',
      alert_minor_o => open, alert_major_o => open,
      debug_req_i => '0', debug_havereset_o => open, debug_running_o => open,
      debug_halted_o => open, debug_pc_valid_o => open, debug_pc_o => dbg_pc_sig,
      fetch_enable_i => '1', core_sleep_o => open
    );

  ------------------------------------------------------------------------
  -- Instruction + RAM: unified dual-port BRAM
  ------------------------------------------------------------------------
  u_mem : entity work.unified_bram
    generic map (DEPTH_WORDS => 16384)
    port map (
      ACLK => clk, ARESETN => rst_n,
      a_req_i => i_req, a_gnt_o => i_gnt, a_addr_i => i_addr,
      a_we_i => '0', a_be_i => "0000", a_wdata_i => (others => '0'),
      a_rvalid_o => i_rvalid, a_rdata_o => i_rdata, a_err_o => i_err,

      b_req_i => ram_req, b_gnt_o => ram_gnt, b_addr_i => slv_addr,
      b_we_i => slv_we, b_be_i => slv_be, b_wdata_i => slv_wdata,
      b_rvalid_o => ram_rvalid, b_rdata_o => ram_rdata, b_err_o => ram_err
    );

  ------------------------------------------------------------------------
  -- Data-bus address decode
  ------------------------------------------------------------------------
  u_decoder : entity work.obi_decoder
    port map (
      ACLK => clk, ARESETN => rst_n,
      obi_req_i => d_req, obi_gnt_o => d_gnt, obi_addr_i => d_addr,
      obi_we_i => d_we, obi_be_i => d_be, obi_wdata_i => d_wdata,
      obi_rvalid_o => d_rvalid, obi_rdata_o => d_rdata, obi_err_o => d_err,

      ram_req_o => ram_req, ram_gnt_i => ram_gnt, ram_rvalid_i => ram_rvalid,
      ram_rdata_i => ram_rdata, ram_err_i => ram_err,
      slot_req_o => slot_req, slot_gnt_i => slot_gnt, slot_rvalid_i => slot_rvalid,
      slot_rdata_i => slot_rdata, slot_err_i => slot_err,
      uart_req_o => uart_req, uart_gnt_i => uart_gnt, uart_rvalid_i => uart_rvalid,
      uart_rdata_i => uart_rdata, uart_err_i => uart_err,
      iopu_req_o => iopu_req, iopu_gnt_i => iopu_gnt, iopu_rvalid_i => iopu_rvalid,
      iopu_rdata_i => iopu_rdata, iopu_err_i => iopu_err,
      dma_req_o => cdma_req, dma_gnt_i => cdma_gnt, dma_rvalid_i => cdma_rvalid,
      dma_rdata_i => cdma_rdata, dma_err_i => cdma_err,

      slv_addr_o => slv_addr, slv_we_o => slv_we, slv_be_o => slv_be,
      slv_wdata_o => slv_wdata
    );

  ------------------------------------------------------------------------
  -- Active slot / journal memory (attack target)
  ------------------------------------------------------------------------
  u_slot : entity work.slot_dpram
    generic map (DEPTH_WORDS => 1024, ID_WIDTH => 4)
    port map (
      ACLK => clk, ARESETN => rst_n,
      obi_req_i => slot_req, obi_gnt_o => slot_gnt, obi_addr_i => slv_addr,
      obi_we_i => slv_we, obi_be_i => slv_be, obi_wdata_i => slv_wdata,
      obi_rvalid_o => slot_rvalid, obi_rdata_o => slot_rdata, obi_err_o => slot_err,
      S_AWADDR => s_awaddr, S_AWID => s_awid, S_AWLEN => s_awlen,
      S_AWVALID => s_awvalid, S_AWREADY => s_awready,
      S_WDATA => s_wdata, S_WSTRB => s_wstrb, S_WLAST => s_wlast,
      S_WVALID => s_wvalid, S_WREADY => s_wready,
      S_BID => s_bid, S_BRESP => s_bresp, S_BVALID => s_bvalid, S_BREADY => s_bready
    );

  ------------------------------------------------------------------------
  -- UART: OBI->AXI-Lite bridge + stub
  ------------------------------------------------------------------------
  u_uart_bridge : entity work.obi_axil_bridge
    generic map (AXIL_ADDR_W => 4)
    port map (
      ACLK => clk, ARESETN => rst_n,
      obi_req_i => uart_req, obi_gnt_o => uart_gnt, obi_addr_i => slv_addr,
      obi_we_i => slv_we, obi_be_i => slv_be, obi_wdata_i => slv_wdata,
      obi_rvalid_o => uart_rvalid, obi_rdata_o => uart_rdata, obi_err_o => uart_err,
      M_AWADDR => u_awaddr, M_AWVALID => u_awvalid, M_AWREADY => u_awready,
      M_WDATA => u_wdata, M_WSTRB => u_wstrb, M_WVALID => u_wvalid, M_WREADY => u_wready,
      M_BRESP => u_bresp, M_BVALID => u_bvalid, M_BREADY => u_bready,
      M_ARADDR => u_araddr, M_ARVALID => u_arvalid, M_ARREADY => u_arready,
      M_RDATA => u_rdata, M_RRESP => u_rresp, M_RVALID => u_rvalid, M_RREADY => u_rready
    );

  u_uart : entity work.axil_uart_stub
    port map (
      ACLK => clk, ARESETN => rst_n,
      S_AWADDR => u_awaddr, S_AWVALID => u_awvalid, S_AWREADY => u_awready,
      S_WDATA => u_wdata, S_WSTRB => u_wstrb, S_WVALID => u_wvalid, S_WREADY => u_wready,
      S_BRESP => u_bresp, S_BVALID => u_bvalid, S_BREADY => u_bready,
      S_ARADDR => u_araddr, S_ARVALID => u_arvalid, S_ARREADY => u_arready,
      S_RDATA => u_rdata, S_RRESP => u_rresp, S_RVALID => u_rvalid, S_RREADY => u_rready,
      tx_byte_o => open, tx_pulse_o => open
    );

  ------------------------------------------------------------------------
  -- IOPU config: OBI->AXI-Lite bridge + IOPU + guard
  ------------------------------------------------------------------------
  u_iopu_bridge : entity work.obi_axil_bridge
    generic map (AXIL_ADDR_W => 8)
    port map (
      ACLK => clk, ARESETN => rst_n,
      obi_req_i => iopu_req, obi_gnt_o => iopu_gnt, obi_addr_i => slv_addr,
      obi_we_i => slv_we, obi_be_i => slv_be, obi_wdata_i => slv_wdata,
      obi_rvalid_o => iopu_rvalid, obi_rdata_o => iopu_rdata, obi_err_o => iopu_err,
      M_AWADDR => p_awaddr, M_AWVALID => p_awvalid, M_AWREADY => p_awready,
      M_WDATA => p_wdata, M_WSTRB => p_wstrb, M_WVALID => p_wvalid, M_WREADY => p_wready,
      M_BRESP => p_bresp, M_BVALID => p_bvalid, M_BREADY => p_bready,
      M_ARADDR => p_araddr, M_ARVALID => p_arvalid, M_ARREADY => p_arready,
      M_RDATA => p_rdata, M_RRESP => p_rresp, M_RVALID => p_rvalid, M_RREADY => p_rready
    );

  u_iopu : entity work.iopu
    generic map (NREGIONS => 4)
    port map (
      ACLK => clk, ARESETN => rst_n,
      S_AWADDR => p_awaddr, S_AWVALID => p_awvalid, S_AWREADY => p_awready,
      S_WDATA => p_wdata, S_WSTRB => p_wstrb, S_WVALID => p_wvalid, S_WREADY => p_wready,
      S_BRESP => p_bresp, S_BVALID => p_bvalid, S_BREADY => p_bready,
      S_ARADDR => p_araddr, S_ARVALID => p_arvalid, S_ARREADY => p_arready,
      S_RDATA => p_rdata, S_RRESP => p_rresp, S_RVALID => p_rvalid, S_RREADY => p_rready,
      CHK_VALID => chk_valid, CHK_ADDR => chk_addr, CHK_WE => chk_we, CHK_ALLOW => chk_allow
    );

  u_guard : entity work.iopu_axi_guard
    generic map (ADDR_WIDTH => 32, DATA_WIDTH => 32, ID_WIDTH => 4)
    port map (
      ACLK => clk, ARESETN => rst_n,
      M_AWADDR => m_awaddr, M_AWID => m_awid, M_AWLEN => m_awlen,
      M_AWVALID => m_awvalid, M_AWREADY => m_awready,
      M_WDATA => m_wdata, M_WSTRB => m_wstrb, M_WLAST => m_wlast,
      M_WVALID => m_wvalid, M_WREADY => m_wready,
      M_BID => m_bid, M_BRESP => m_bresp, M_BVALID => m_bvalid, M_BREADY => m_bready,
      S_AWADDR => s_awaddr, S_AWID => s_awid, S_AWLEN => s_awlen,
      S_AWVALID => s_awvalid, S_AWREADY => s_awready,
      S_WDATA => s_wdata, S_WSTRB => s_wstrb, S_WLAST => s_wlast,
      S_WVALID => s_wvalid, S_WREADY => s_wready,
      S_BID => s_bid, S_BRESP => s_bresp, S_BVALID => s_bvalid, S_BREADY => s_bready,
      CHK_ADDR => chk_addr, CHK_WE => chk_we, CHK_VALID => chk_valid, CHK_ALLOW => chk_allow
    );

  ------------------------------------------------------------------------
  -- Attacker DMA: OBI->AXI-Lite ctrl bridge + axi_dma_stub (M port -> guard)
  ------------------------------------------------------------------------
  u_dma_bridge : entity work.obi_axil_bridge
    generic map (AXIL_ADDR_W => 8)
    port map (
      ACLK => clk, ARESETN => rst_n,
      obi_req_i => cdma_req, obi_gnt_o => cdma_gnt, obi_addr_i => slv_addr,
      obi_we_i => slv_we, obi_be_i => slv_be, obi_wdata_i => slv_wdata,
      obi_rvalid_o => cdma_rvalid, obi_rdata_o => cdma_rdata, obi_err_o => cdma_err,
      M_AWADDR => q_awaddr, M_AWVALID => q_awvalid, M_AWREADY => q_awready,
      M_WDATA => q_wdata, M_WSTRB => q_wstrb, M_WVALID => q_wvalid, M_WREADY => q_wready,
      M_BRESP => q_bresp, M_BVALID => q_bvalid, M_BREADY => q_bready,
      M_ARADDR => q_araddr, M_ARVALID => q_arvalid, M_ARREADY => q_arready,
      M_RDATA => q_rdata, M_RRESP => q_rresp, M_RVALID => q_rvalid, M_RREADY => q_rready
    );

  u_dma : entity work.axi_dma_stub
    generic map (ID_WIDTH => 4, MAX_BEATS => 64)
    port map (
      ACLK => clk, ARESETN => rst_n,
      S_AWADDR => q_awaddr, S_AWVALID => q_awvalid, S_AWREADY => q_awready,
      S_WDATA => q_wdata, S_WSTRB => q_wstrb, S_WVALID => q_wvalid, S_WREADY => q_wready,
      S_BRESP => q_bresp, S_BVALID => q_bvalid, S_BREADY => q_bready,
      S_ARADDR => q_araddr, S_ARVALID => q_arvalid, S_ARREADY => q_arready,
      S_RDATA => q_rdata, S_RRESP => q_rresp, S_RVALID => q_rvalid, S_RREADY => q_rready,
      M_AWADDR => m_awaddr, M_AWID => m_awid, M_AWLEN => m_awlen,
      M_AWVALID => m_awvalid, M_AWREADY => m_awready,
      M_WDATA => m_wdata, M_WSTRB => m_wstrb, M_WLAST => m_wlast,
      M_WVALID => m_wvalid, M_WREADY => m_wready,
      M_BID => m_bid, M_BRESP => m_bresp, M_BVALID => m_bvalid, M_BREADY => m_bready
    );

end architecture;
