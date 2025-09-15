
#ifndef MASKYTASKY_H
#define MASKYTASKY_H

#ifdef MASKYTASKY_EXPORTS
#define MASKYTASKY_API __declspec(dllexport)
#else
#define MASKYTASKY_API __declspec(dllimport)
#endif

#include <windows.h>
#include <string>

extern "C" {
    MASKYTASKY_API BOOL AddScheduledTask(
        LPCSTR computerName,
        LPCSTR taskName,
        LPCSTR program,
        LPCSTR argument,
        LPCSTR userName,
        LPCSTR scheduleType,
        LPCSTR time,
        LPCSTR days
    );

    MASKYTASKY_API BOOL DeleteScheduledTask(
        LPCSTR computerName,
        LPCSTR taskName
    );

    MASKYTASKY_API void ExecuteMASKYTASKY(int argc, char* argv[]);
}

#endif // MASKYTASKY_H
