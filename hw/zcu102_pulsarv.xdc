# PULSAR-V ZCU102 board constraints.
#
# UART: PACKAGE_PIN E13 (rx) / F13 (tx), LVCMOS33, Bank 49 -- the exact wire
# routed to the onboard CP2108 quad-UART channel 2 (UG1182 Table 3-16),
# the same two pins the pulp-platform Cheshire SoC uses for its CP2108 UART
# (target/xilinx/constraints/zcu102.xdc in that repository).
set_property -dict {PACKAGE_PIN E13 IOSTANDARD LVCMOS33} [get_ports uart_rx_i]
set_property -dict {PACKAGE_PIN F13 IOSTANDARD LVCMOS33} [get_ports uart_tx_o]

# Diagnostic LEDs, Bank 44 -- same 8 pins as ZCU102's user LEDs (master board
# XDC / UG1182), reused here purely as a synthesis-retention anchor + a
# visible liveness signal (see pulsarv_zcu102_top.vhd's gpio_led_o comment).
set_property -dict {PACKAGE_PIN AG14 IOSTANDARD LVCMOS33} [get_ports {gpio_led_o[0]}]
set_property -dict {PACKAGE_PIN AF13 IOSTANDARD LVCMOS33} [get_ports {gpio_led_o[1]}]
set_property -dict {PACKAGE_PIN AE13 IOSTANDARD LVCMOS33} [get_ports {gpio_led_o[2]}]
set_property -dict {PACKAGE_PIN AJ14 IOSTANDARD LVCMOS33} [get_ports {gpio_led_o[3]}]
set_property -dict {PACKAGE_PIN AJ15 IOSTANDARD LVCMOS33} [get_ports {gpio_led_o[4]}]
set_property -dict {PACKAGE_PIN AH13 IOSTANDARD LVCMOS33} [get_ports {gpio_led_o[5]}]
set_property -dict {PACKAGE_PIN AH14 IOSTANDARD LVCMOS33} [get_ports {gpio_led_o[6]}]
set_property -dict {PACKAGE_PIN AL12 IOSTANDARD LVCMOS33} [get_ports {gpio_led_o[7]}]

# Clock/reset come from the PS (pl_clk0/pl_resetn0 via psu0), not an external
# pin -- no create_clock needed here; the zynq_ultra_ps_e IP carries its own
# timing constraints for pl_clk0.
