-- PULSAR-V real ZCU102 board top. Same internal SoC as pulsarv_soc_top.vhd
-- (CV32E40S + decoder + IOPU/guard + attacker DMA + RAM/slot memories), but:
--   - clock/reset come from the Zynq UltraScale+ PS's pl_clk0/pl_resetn0
--     (this board has no external oscillator wired into this flow -- see
--     the README), via a minimal PS IP instance (FPGA_PL0 and
--     M_AXI_HPM0_LPD enabled; the port list below matches the generated IP).
--   - the UART is the real Xilinx AXI UART Lite IP (matches
--     firmware/uart_hw.c's existing RX@0x00/TX@0x04/STAT@0x08 register
--     map exactly), not axil_uart_stub -- routed to PACKAGE_PIN E13 (rx) /
--     F13 (tx), the wire that reaches the board's CP2108 UART channel 2
--     (see hw/zcu102_pulsarv.xdc).
--   - a small LED debug output (gpio_led_o) replaces the DBG_* ports used to
--     keep the OOC-only synth (pulsarv_soc_top.vhd) from being swept to
--     nothing -- a real implementation needs every port pinned, so the wide
--     debug buses used there aren't appropriate here; this narrow XOR-fold
--     serves the same "don't let synthesis prune the SoC" purpose plus
--     doubles as a bring-up liveness indicator.
--
-- Address map: RAM 0x0000_0000, IOPU 0x4000_0000,
-- DMA 0x4040_0000, UART 0x4060_0000, SLOT 0xC000_0000.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity pulsarv_zcu102_top is
  generic (
    -- absolute path to firmware/pulsarv_hw.mem, supplied by impl_zcu102.tcl;
    -- baked into the BRAM so the bitstream carries the firmware with it
    FW_MEM_FILE : string := ""
  );
  port (
    uart_rx_i  : in  std_logic;
    uart_tx_o  : out std_logic;
    gpio_led_o : out std_logic_vector(7 downto 0)
  );
end entity;

architecture rtl of pulsarv_zcu102_top is

  component cv32e40s_core is
    -- PMP MUST be enabled here. The defensible novelty claim is the
    -- update-commit-bound co-attestation of live CPU PMP/ePMP/Smepmp state
    -- AND live IOPMP policy (see PULSAR-V_adversarial_prior_art_report.pdf,
    -- §D). With the core's default PMP_NUM_REGIONS=0 the PMP CSRs are tied to
    -- zero, so the CPU half of that claim would not exist in the artifact.
    -- 16 regions matches what firmware/pmp.c measures (pmpcfg0..3,
    -- pmpaddr0..15); enabling PMP also instantiates mseccfg (Smepmp/ePMP).
    -- Only integer generics are crossed into the SystemVerilog module; the
    -- struct-typed reset-value parameters keep their RTL defaults.
    generic (
      PMP_NUM_REGIONS : integer := 0;
      PMP_GRANULARITY : integer := 0
    );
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

  -- Port list of the generated psu0 IP. M_AXI_HPM0_LPD is enabled so the ARM
  -- application processor can act as an EXTERNAL bus master against the
  -- active slot: a master the attested CV32E40S never programs and that CPU
  -- PMP cannot mediate (see hw/ps_axi_attacker.vhd).
  component psu0 is
    port (
      maxihpm0_lpd_aclk : in  std_logic;
      maxigp2_awid      : out std_logic_vector(15 downto 0);
      maxigp2_awaddr    : out std_logic_vector(39 downto 0);
      maxigp2_awlen     : out std_logic_vector(7 downto 0);
      maxigp2_awsize    : out std_logic_vector(2 downto 0);
      maxigp2_awburst   : out std_logic_vector(1 downto 0);
      maxigp2_awlock    : out std_logic;
      maxigp2_awcache   : out std_logic_vector(3 downto 0);
      maxigp2_awprot    : out std_logic_vector(2 downto 0);
      maxigp2_awvalid   : out std_logic;
      maxigp2_awuser    : out std_logic_vector(15 downto 0);
      maxigp2_awready   : in  std_logic;
      maxigp2_wdata     : out std_logic_vector(31 downto 0);
      maxigp2_wstrb     : out std_logic_vector(3 downto 0);
      maxigp2_wlast     : out std_logic;
      maxigp2_wvalid    : out std_logic;
      maxigp2_wready    : in  std_logic;
      maxigp2_bid       : in  std_logic_vector(15 downto 0);
      maxigp2_bresp     : in  std_logic_vector(1 downto 0);
      maxigp2_bvalid    : in  std_logic;
      maxigp2_bready    : out std_logic;
      maxigp2_arid      : out std_logic_vector(15 downto 0);
      maxigp2_araddr    : out std_logic_vector(39 downto 0);
      maxigp2_arlen     : out std_logic_vector(7 downto 0);
      maxigp2_arsize    : out std_logic_vector(2 downto 0);
      maxigp2_arburst   : out std_logic_vector(1 downto 0);
      maxigp2_arlock    : out std_logic;
      maxigp2_arcache   : out std_logic_vector(3 downto 0);
      maxigp2_arprot    : out std_logic_vector(2 downto 0);
      maxigp2_arvalid   : out std_logic;
      maxigp2_aruser    : out std_logic_vector(15 downto 0);
      maxigp2_arready   : in  std_logic;
      maxigp2_rid       : in  std_logic_vector(15 downto 0);
      maxigp2_rdata     : in  std_logic_vector(31 downto 0);
      maxigp2_rresp     : in  std_logic_vector(1 downto 0);
      maxigp2_rlast     : in  std_logic;
      maxigp2_rvalid    : in  std_logic;
      maxigp2_rready    : out std_logic;
      maxigp2_awqos     : out std_logic_vector(3 downto 0);
      maxigp2_arqos     : out std_logic_vector(3 downto 0);
      pl_resetn0        : out std_logic;
      pl_clk0           : out std_logic
    );
  end component;

  -- MMCM: 100 MHz pl_clk0 -> 50 MHz SoC clock. Needed because the PS clock is
  -- NOT under this bitstream's control: PCAP reprograms only the PL, while
  -- pl_clk0 is fixed by the FSBL in the SD card's BOOT.BIN. Measured on the
  -- board (scripts/read_pl_clk.py, reading CRL_APB): IOPLL 1500 MHz / 15 =
  -- exactly 100.000 MHz -- above this design's ~87 MHz closure ceiling, so we
  -- divide it down in fabric rather than pretend we can constrain it away.
  component clkwiz0 is
    port (
      clk_in1  : in  std_logic;
      clk_out1 : out std_logic;
      locked   : out std_logic
    );
  end component;

  component uart0 is
    port (
      s_axi_aclk    : in  std_logic;
      s_axi_aresetn : in  std_logic;
      interrupt     : out std_logic;
      s_axi_awaddr  : in  std_logic_vector(3 downto 0);
      s_axi_awvalid : in  std_logic;
      s_axi_awready : out std_logic;
      s_axi_wdata   : in  std_logic_vector(31 downto 0);
      s_axi_wstrb   : in  std_logic_vector(3 downto 0);
      s_axi_wvalid  : in  std_logic;
      s_axi_wready  : out std_logic;
      s_axi_bresp   : out std_logic_vector(1 downto 0);
      s_axi_bvalid  : out std_logic;
      s_axi_bready  : in  std_logic;
      s_axi_araddr  : in  std_logic_vector(3 downto 0);
      s_axi_arvalid : in  std_logic;
      s_axi_arready : out std_logic;
      s_axi_rdata   : out std_logic_vector(31 downto 0);
      s_axi_rresp   : out std_logic_vector(1 downto 0);
      s_axi_rvalid  : out std_logic;
      s_axi_rready  : in  std_logic;
      rx            : in  std_logic;
      tx            : out std_logic
    );
  end component;

  signal clk : std_logic;             -- 50 MHz SoC clock (MMCM output)
  signal rst_n : std_logic;           -- released only once the MMCM has locked
  signal ps_clk : std_logic;          -- raw 100 MHz pl_clk0
  signal ps_rst_n : std_logic;        -- raw pl_resetn0
  signal mmcm_locked : std_logic;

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

  -- bridge -> UART AXI-Lite (4-bit addr, matches axi_uartlite's real map)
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

  -- PS master (the external attacker) -> ps_axi_attacker shim
  signal ps_awid   : std_logic_vector(15 downto 0);
  signal ps_awaddr : std_logic_vector(39 downto 0);
  signal ps_awlen  : std_logic_vector(7 downto 0);
  signal ps_awvalid, ps_awready : std_logic;
  signal ps_wdata  : std_logic_vector(31 downto 0);
  signal ps_wstrb  : std_logic_vector(3 downto 0);
  signal ps_wlast, ps_wvalid, ps_wready : std_logic;
  signal ps_bid    : std_logic_vector(15 downto 0);
  signal ps_bresp  : std_logic_vector(1 downto 0);
  signal ps_bvalid, ps_bready : std_logic;
  signal ps_arid   : std_logic_vector(15 downto 0);
  signal ps_araddr : std_logic_vector(39 downto 0);
  signal ps_arlen  : std_logic_vector(7 downto 0);
  signal ps_arvalid, ps_arready : std_logic;
  signal ps_rid    : std_logic_vector(15 downto 0);
  signal ps_rdata  : std_logic_vector(31 downto 0);
  signal ps_rresp  : std_logic_vector(1 downto 0);
  signal ps_rlast, ps_rvalid, ps_rready : std_logic;
  signal ps_write_seen : std_logic;

  -- attacker (PS shim) M port -> guard M port
  signal m_awaddr : std_logic_vector(31 downto 0);
  signal m_awid   : std_logic_vector(15 downto 0);
  signal m_awlen  : std_logic_vector(7 downto 0);
  signal m_awvalid, m_awready : std_logic;
  signal m_wdata  : std_logic_vector(31 downto 0);
  signal m_wstrb  : std_logic_vector(3 downto 0);
  signal m_wlast, m_wvalid, m_wready : std_logic;
  signal m_bid    : std_logic_vector(15 downto 0);
  signal m_bresp  : std_logic_vector(1 downto 0);
  signal m_bvalid, m_bready : std_logic;

  -- guard S port -> slot_dpram AXI4 port
  signal s_awaddr : std_logic_vector(31 downto 0);
  signal s_awid   : std_logic_vector(15 downto 0);
  signal s_awlen  : std_logic_vector(7 downto 0);
  signal s_awvalid, s_awready : std_logic;
  signal s_wdata  : std_logic_vector(31 downto 0);
  signal s_wstrb  : std_logic_vector(3 downto 0);
  signal s_wlast, s_wvalid, s_wready : std_logic;
  signal s_bid    : std_logic_vector(15 downto 0);
  signal s_bresp  : std_logic_vector(1 downto 0);
  signal s_bvalid, s_bready : std_logic;

  signal dbg_pc_sig : std_logic_vector(31 downto 0);
  signal mcycle_sig : std_logic_vector(63 downto 0);

begin
  -- keeps every subsystem (incl. the guard/IOPU/DMA write path) reachable
  -- from a real pinned output, and blinks visibly once firmware runs.
  -- bit7 = sticky "an external PS write reached the guard" (bring-up aid);
  -- lower bits keep the liveness XOR-fold that also anchors the design against
  -- being optimised away.
  gpio_led_o(7) <= ps_write_seen;
  gpio_led_o(6 downto 0) <= dbg_pc_sig(6 downto 0) xor mcycle_sig(6 downto 0)
                            xor d_rdata(6 downto 0) xor i_rdata(6 downto 0);

  ------------------------------------------------------------------------
  -- Zynq PS: clock/reset source only (no PS-side memory/AXI use)
  ------------------------------------------------------------------------
  u_psu : psu0
    port map (
      maxihpm0_lpd_aclk => clk,          -- PS master runs in the SoC domain
      maxigp2_awid => ps_awid, maxigp2_awaddr => ps_awaddr,
      maxigp2_awlen => ps_awlen, maxigp2_awsize => open,
      maxigp2_awburst => open, maxigp2_awlock => open,
      maxigp2_awcache => open, maxigp2_awprot => open,
      maxigp2_awvalid => ps_awvalid, maxigp2_awuser => open,
      maxigp2_awready => ps_awready,
      maxigp2_wdata => ps_wdata, maxigp2_wstrb => ps_wstrb,
      maxigp2_wlast => ps_wlast, maxigp2_wvalid => ps_wvalid,
      maxigp2_wready => ps_wready,
      maxigp2_bid => ps_bid, maxigp2_bresp => ps_bresp,
      maxigp2_bvalid => ps_bvalid, maxigp2_bready => ps_bready,
      maxigp2_arid => ps_arid, maxigp2_araddr => ps_araddr,
      maxigp2_arlen => ps_arlen, maxigp2_arsize => open,
      maxigp2_arburst => open, maxigp2_arlock => open,
      maxigp2_arcache => open, maxigp2_arprot => open,
      maxigp2_arvalid => ps_arvalid, maxigp2_aruser => open,
      maxigp2_arready => ps_arready,
      maxigp2_rid => ps_rid, maxigp2_rdata => ps_rdata,
      maxigp2_rresp => ps_rresp, maxigp2_rlast => ps_rlast,
      maxigp2_rvalid => ps_rvalid, maxigp2_rready => ps_rready,
      maxigp2_awqos => open, maxigp2_arqos => open,
      pl_resetn0 => ps_rst_n,
      pl_clk0    => ps_clk
    );

  ------------------------------------------------------------------------
  -- EXTERNAL attacker: the ARM PS drives the guarded path into the slot.
  -- The attested CV32E40S never programs this master.
  ------------------------------------------------------------------------
  u_ps_attacker : entity work.ps_axi_attacker
    generic map (ID_WIDTH => 16, SLOT_BASE => x"C0000000",
                 SLOT_ADDR_BITS => 12)
    port map (
      ACLK => clk, ARESETN => rst_n,
      S_AWID => ps_awid, S_AWADDR => ps_awaddr, S_AWLEN => ps_awlen,
      S_AWVALID => ps_awvalid, S_AWREADY => ps_awready,
      S_WDATA => ps_wdata, S_WSTRB => ps_wstrb, S_WLAST => ps_wlast,
      S_WVALID => ps_wvalid, S_WREADY => ps_wready,
      S_BID => ps_bid, S_BRESP => ps_bresp, S_BVALID => ps_bvalid,
      S_BREADY => ps_bready,
      S_ARID => ps_arid, S_ARADDR => ps_araddr, S_ARLEN => ps_arlen,
      S_ARVALID => ps_arvalid, S_ARREADY => ps_arready,
      S_RID => ps_rid, S_RDATA => ps_rdata, S_RRESP => ps_rresp,
      S_RLAST => ps_rlast, S_RVALID => ps_rvalid, S_RREADY => ps_rready,
      M_AWADDR => m_awaddr, M_AWID => m_awid, M_AWLEN => m_awlen,
      M_AWVALID => m_awvalid, M_AWREADY => m_awready,
      M_WDATA => m_wdata, M_WSTRB => m_wstrb, M_WLAST => m_wlast,
      M_WVALID => m_wvalid, M_WREADY => m_wready,
      M_BID => m_bid, M_BRESP => m_bresp, M_BVALID => m_bvalid,
      M_BREADY => m_bready,
      ps_write_seen_o => ps_write_seen
    );

  u_clkwiz : clkwiz0
    port map (
      clk_in1  => ps_clk,
      clk_out1 => clk,
      locked   => mmcm_locked
    );

  -- hold the SoC in reset until the MMCM has locked, so the core never runs
  -- on an unstable clock
  rst_n <= ps_rst_n and mmcm_locked;

  ------------------------------------------------------------------------
  -- CV32E40S core
  ------------------------------------------------------------------------
  u_core : cv32e40s_core
    generic map (
      PMP_NUM_REGIONS => 16,
      PMP_GRANULARITY => 0
    )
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
    generic map (DEPTH_WORDS => 16384, INIT_FILE => FW_MEM_FILE)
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
    generic map (DEPTH_WORDS => 1024, ID_WIDTH => 16)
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
  -- UART: OBI->AXI-Lite bridge + real Xilinx AXI UART Lite IP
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

  u_uart : uart0
    port map (
      s_axi_aclk => clk, s_axi_aresetn => rst_n,
      interrupt => open,
      s_axi_awaddr => u_awaddr, s_axi_awvalid => u_awvalid, s_axi_awready => u_awready,
      s_axi_wdata => u_wdata, s_axi_wstrb => u_wstrb, s_axi_wvalid => u_wvalid, s_axi_wready => u_wready,
      s_axi_bresp => u_bresp, s_axi_bvalid => u_bvalid, s_axi_bready => u_bready,
      s_axi_araddr => u_araddr, s_axi_arvalid => u_arvalid, s_axi_arready => u_arready,
      s_axi_rdata => u_rdata, s_axi_rresp => u_rresp, s_axi_rvalid => u_rvalid, s_axi_rready => u_rready,
      rx => uart_rx_i, tx => uart_tx_o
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
    generic map (ADDR_WIDTH => 32, DATA_WIDTH => 32, ID_WIDTH => 16)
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
  -- DMA control window (0x4040_0000) is retained as a terminated AXI-Lite
  -- slave so firmware MMIO there still completes. The on-chip DMA engine
  -- (hw/axi_dma_stub.vhd) is not on the board's guarded path: the attacker is
  -- the ARM PS (see u_ps_attacker). The engine is exercised in simulation
  -- (make -C hw sim-dma-attack).
  ------------------------------------------------------------------------
  cdma_gnt    <= cdma_req;
  cdma_err    <= '0';
  cdma_rdata  <= (others => '0');

  dma_resp : process(clk)
  begin
    if rising_edge(clk) then
      if rst_n = '0' then
        cdma_rvalid <= '0';
      else
        cdma_rvalid <= cdma_req;
      end if;
    end if;
  end process;

end architecture;
