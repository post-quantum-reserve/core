# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Pins from the AXKU5 user manual V1.1: parts 2.5 (clock), 3.6 (serial port) and 3.9 (keys, LEDs).
# The manual doesn't give the voltage of banks 84 and 87. 3.3 V is what it says for the expansion port,
# whose pins are in these banks. Check it in the schematic that comes with your card.

# 200 MHz oscillator with a 100 ohm resistor on the card. LVDS_25 inputs without internal termination
# work at any bank voltage (DS922).
set_property -dict {PACKAGE_PIN AC13 IOSTANDARD LVDS_25} [get_ports sys_clk_p]
set_property -dict {PACKAGE_PIN AC14 IOSTANDARD LVDS_25} [get_ports sys_clk_n]
create_clock -period 5.000 [get_ports sys_clk_p]
# From the buffer next to the pin to a clock manager in another column (UG572).
set_property CLOCK_DEDICATED_ROUTE ANY_CMT_COLUMN [get_nets osc]

set_property -dict {PACKAGE_PIN AE15 IOSTANDARD LVCMOS33} [get_ports uart_rxd]
set_property -dict {PACKAGE_PIN AD15 IOSTANDARD LVCMOS33 DRIVE 8 SLEW SLOW} [get_ports uart_txd]
set_property -dict {PACKAGE_PIN J14 IOSTANDARD LVCMOS33} [get_ports key1_n]
set_property -dict {PACKAGE_PIN J12 IOSTANDARD LVCMOS33 DRIVE 8 SLEW SLOW} [get_ports {led[0]}]
set_property -dict {PACKAGE_PIN H14 IOSTANDARD LVCMOS33 DRIVE 8 SLEW SLOW} [get_ports {led[1]}]

# Slow signals that the design synchronises itself.
set_false_path -from [get_ports {uart_rxd key1_n}]
set_false_path -to [get_ports {uart_txd led[*]}]

# The chip turns itself off when it gets too hot.
set_property BITSTREAM.CONFIG.OVERTEMPSHUTDOWN ENABLE [current_design]
