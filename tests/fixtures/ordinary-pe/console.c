#include <stdio.h>

static unsigned line_total(unsigned units, unsigned cents)
{
    return units * cents;
}

int main(void)
{
    unsigned total = line_total(12, 125) + line_total(3, 450);
    puts("Stationery receipt");
    printf("Total: %u.%02u\n", total / 100, total % 100);
    return 0;
}
