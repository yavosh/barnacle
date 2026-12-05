#include <windows.h>

int WINAPI WinMain(HINSTANCE instance, HINSTANCE previous, LPSTR command, int show)
{
    (void)instance;
    (void)previous;
    (void)command;
    (void)show;
    MessageBoxA(NULL, "12 folders and 3 cartons of paper received.",
                "Stationery receipt", MB_OK | MB_ICONINFORMATION);
    return 0;
}
