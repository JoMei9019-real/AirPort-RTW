#!/usr/bin/env python3
"""Exercise the shipped CLI with a fake service and no privileged operations."""
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
program = (root / 'ctl/rtw-watchdog.c').read_text()
# Only replace platform includes. The command parser, transport and output
# validation below are compiled directly from the production source.
program = '\n'.join(line for line in program.splitlines()
                    if not line.startswith(('#include <CoreFoundation/', '#include <IOKit/')))
mock = r'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
typedef const char *CFStringRef;
typedef const void *CFTypeRef;
typedef const char *CFDictionaryRef;
typedef int io_service_t, kern_return_t;
#define kCFAllocatorDefault NULL
#define kCFStringEncodingUTF8 0
#define CFSTR(x) (x)
#define kIOMainPortDefault 0
#define KERN_SUCCESS 0
static int kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks;
static const char *operation_seen;
#define geteuid() (getenv("ADMIN")?0:501)
static CFDictionaryRef CFDictionaryCreate(void *a,const void **keys,const void **values,
                                        int count,int *kc,int *vc) {
    assert(!a && count==1 && kc && vc);
    assert(!strcmp(keys[0],"RTWWatchdogCommand"));
    return values[0];
}
static void CFRelease(CFTypeRef value){assert(value);}
static int IOServiceMatching(const char *driver){assert(!strcmp(driver,"AirPortRTW"));return 1;}
static int IOServiceGetMatchingService(int port,int match){
    assert(port==0 && match==1);return getenv("NO_DRIVER")?0:1;
}
static void IOObjectRelease(int service){assert(service==1);}
static kern_return_t IORegistryEntrySetCFProperties(int service,CFDictionaryRef dict){
    assert(service==1 && getenv("ADMIN") && !operation_seen);
    assert(getenv("EXPECTED") && !strcmp(dict,getenv("EXPECTED")));
    operation_seen=dict;return getenv("REJECT")?1:0;
}
static CFTypeRef IORegistryEntryCreateCFProperty(int service,const char *key,void *a,int options){
    assert(service==1 && !a && !options && !strcmp(key,"WATCHDOG_DIAGNOSTICS"));
    assert((operation_seen!=NULL)==(getenv("EXPECTED")!=NULL));
    return getenv("SNAPSHOT");
}
static int CFGetTypeID(CFTypeRef v){assert(v);return 1;}
static int CFStringGetTypeID(void){return 1;}
static int CFStringGetCString(CFStringRef s,char *out,size_t cap,int enc){
    assert(!enc);if(strlen(s)>=cap)return 0;strcpy(out,s);return 1;
}
'''
with tempfile.TemporaryDirectory() as d:
    p = Path(d)
    (p / 'tool.c').write_text(mock + program)
    exe = p / 'rtw-watchdog'
    subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror',
                    str(p/'tool.c'), '-o', str(exe)], check=True)

    def invoke(args, expected, **settings):
        env = {k:v for k,v in os.environ.items()
               if k not in ('ADMIN','EXPECTED','REJECT','NO_DRIVER','SNAPSHOT')}
        run = subprocess.run([str(exe), *args], env={**env, **settings}, timeout=5,
                             text=True, capture_output=True)
        assert run.returncode == expected, (args, run.returncode, run.stderr)
        return run

    off = "mode=off boot_enabled=0 state=off samples=0 alerts=0\nlast_reason=none"
    on = "mode=diagnostic boot_enabled=1 state=waiting samples=0 alerts=0\nlast_reason=none"
    for args in ([], ['status']):
        assert invoke(args, 0, SNAPSHOT=off).stdout == off+'\n'
    assert '-rtwwatchdog' in invoke(['--help'], 0).stdout
    invoke(['restart'], 2, ADMIN='1')
    invoke(['on','off'], 2, ADMIN='1')
    invoke(['status'], 1, NO_DRIVER='1')
    invoke(['status'], 1)
    for command, result in [('on',on), ('off',off), ('reset',on)]:
        assert 'sudo' in invoke([command], 1, SNAPSHOT=result).stderr
        request = dict(ADMIN='1', EXPECTED=command)
        invoke([command], 1, REJECT='1', **request)
        invoke([command], 0, SNAPSHOT=result, **request)
        wrong = off if command=='on' else on.replace('alerts=0','alerts=3')
        invoke([command], 1, SNAPSHOT=wrong, **request)
    print('PASS: CLI commands, root checks, dictionary keys, missing driver, rejection and readback')
