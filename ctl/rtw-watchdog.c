/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
 * AirPort-RTW association watchdog. No Wi-Fi credentials or hardware controls.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void usage(FILE *stream) {
    fprintf(stream, "Usage: rtw-watchdog [status | on | off | reset]\n"
                    "status reads the current diagnostic snapshot.\n"
                    "Use sudo for on/off (until driver reload) or reset (clear counters only).\n"
                    "Use the OpenCore boot argument -rtwwatchdog to start with monitoring on.\n");
}

static int read_status(io_service_t service, const char *command) {
    CFTypeRef value = IORegistryEntryCreateCFProperty(service, CFSTR("WATCHDOG_DIAGNOSTICS"),
                                                      kCFAllocatorDefault, 0);
    char text[1024];
    int ok = value && CFGetTypeID(value) == CFStringGetTypeID() &&
             CFStringGetCString((CFStringRef)value, text, sizeof(text), kCFStringEncodingUTF8);
    if (value) CFRelease(value);
    if (!ok) {
        fprintf(stderr, "Watchdog unavailable. Check that AirPortRTW 1.4.0 Beta 3 is loaded.\n");
        return 1;
    }
    puts(text);
    if ((!strcmp(command, "on") && !strstr(text, "mode=diagnostic ")) ||
        (!strcmp(command, "off") && !strstr(text, "mode=off ")) ||
        (!strcmp(command, "reset") && !strstr(text, "alerts=0\n"))) {
        fprintf(stderr, "The driver did not confirm the requested state.\n");
        return 1;
    }
    return 0;
}

static int update(io_service_t service, CFStringRef operation) {
    const void *keys[] = {CFSTR("RTWWatchdogCommand")};
    const void *values[] = {operation};
    CFDictionaryRef dict = CFDictionaryCreate(kCFAllocatorDefault, keys, values, 1,
                                             &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!dict) return 1;
    kern_return_t result = IORegistryEntrySetCFProperties(service, dict);
    CFRelease(dict);
    if (result != KERN_SUCCESS) {
        fprintf(stderr, "Watchdog request rejected (0x%08x). Check the loaded kext and privileges.\n",
                (unsigned)result);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 2) { usage(stderr); return 2; }
    const char *command = argc == 2 ? argv[1] : "status";
    CFStringRef operation = NULL;
    if (!strcmp(command, "--help")) { usage(stdout); return 0; }
    if (!strcmp(command, "on")) operation = CFSTR("on");
    else if (!strcmp(command, "off")) operation = CFSTR("off");
    else if (!strcmp(command, "reset")) operation = CFSTR("reset");
    else if (strcmp(command, "status")) { usage(stderr); return 2; }
    if (operation && geteuid() != 0) {
        fprintf(stderr, "Use sudo for rtw-watchdog %s.\n", command);
        return 1;
    }
    io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AirPortRTW"));
    if (!service) { fprintf(stderr, "AirPortRTW service not found.\n"); return 1; }
    int result = operation ? update(service, operation) : 0;
    if (!result) result = read_status(service, command);
    IOObjectRelease(service);
    return result;
}
