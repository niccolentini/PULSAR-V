/* Xilinx AXI UART Lite driver (ZCU102 fabric UART). Implements the same uart.h
   API as the QEMU NS16550 uart.c, so firmware print code is unchanged. Selected
   at link time for the -DPULSAR_HW board build. */
#include <stdint.h>
#include "uart.h"

#ifndef UART_BASE
#define UART_BASE 0x40600000u
#endif

#define UL_RX     0x00u                /* Rx FIFO */
#define UL_TX     0x04u                /* Tx FIFO */
#define UL_STAT   0x08u                /* status reg */
#define STAT_RXVALID 0x01u             /* bit0: Rx FIFO has data */
#define STAT_TXFULL 0x08u              /* bit3: Tx FIFO full */

static volatile uint32_t *const ul = (uint32_t *)UART_BASE;

void uart_putc(char c)
{
    while (ul[UL_STAT/4] & STAT_TXFULL)
        ;
    ul[UL_TX/4] = (uint8_t)c;
}

void uart_puts(const char *s)
{
    for (; *s; ++s) {
        if (*s == '\n')
            uart_putc('\r');
        uart_putc(*s);
    }
}

int uart_getc(void)
{
    while ((ul[UL_STAT/4] & STAT_RXVALID) == 0)
        ;
    return (int)(ul[UL_RX/4] & 0xff);
}

int uart_try_getc(void)
{
    if ((ul[UL_STAT/4] & STAT_RXVALID) == 0)
        return -1;
    return (int)(ul[UL_RX/4] & 0xff);
}
