/* NS16550A UART on the QEMU 'virt' machine (base 0x10000000). Poll THRE
   before writing so output is never dropped. Enough to stream the report. */
#include <stdint.h>
#include "uart.h"

#define UART0_BASE 0x10000000u
#define UART_THR   0x00u   /* transmit holding register */
#define UART_LSR   0x05u   /* line status register       */
#define LSR_THRE   0x20u   /* transmit holding empty      */

static volatile uint8_t *const uart = (uint8_t *)UART0_BASE;

void uart_putc(char c)
{
    while ((uart[UART_LSR] & LSR_THRE) == 0)
        ;
    uart[UART_THR] = (uint8_t)c;
}

void uart_puts(const char *s)
{
    for (; *s; ++s) {
        if (*s == '\n')
            uart_putc('\r');
        uart_putc(*s);
    }
}
