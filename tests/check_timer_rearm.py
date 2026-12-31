#!/usr/bin/env python3
"""Exercise the timer and the public-KPI thread-call wrapper together."""
import os
from pathlib import Path
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1]/'src/compat'
compat = (src/'rtw88_compat.c').read_text()
timers = compat[compat.index('static void timer_call_fn('):compat.index('/*  mac80211 callbacks')]
timers += compat[compat.index('int timer_delete_sync('):compat.index('/*  Init / exit')]
wrapper = (src/'rtw88_thread_call.c').read_text()
wrapper = wrapper[wrapper.index('struct rtw88_call {'):]
def bare_header(name):
    return '\n'.join(line for line in (src/name).read_text().splitlines()
                     if not line.startswith('#include'))+'\n'

# Only the native scheduling and lock primitives are mocked. A test thread
# delivers a call before, during or after synchronous cancellation begins.
pre = r'''
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <sched.h>
typedef void *thread_call_param_t;
typedef void (*thread_call_func_t)(void *,void *);
typedef void *thread_call_t;
typedef bool boolean_t;
typedef struct { pthread_mutex_t m; pthread_cond_t cv; } IOLock;
static IOLock *work_state_lock;
static IOLock *IOLockAlloc(void) {
    IOLock *p=calloc(1,sizeof(*p)); assert(p);
    assert(!pthread_mutex_init(&p->m,NULL)); assert(!pthread_cond_init(&p->cv,NULL)); return p;
}
static void IOLockFree(IOLock *p) {
    assert(!pthread_cond_destroy(&p->cv)); assert(!pthread_mutex_destroy(&p->m)); free(p);
}
static void IOLockLock(IOLock *p){assert(!pthread_mutex_lock(&p->m));}
static void IOLockUnlock(IOLock *p){assert(!pthread_mutex_unlock(&p->m));}
static void IOLockSleep(IOLock *p,void *ev,int mode){assert(!pthread_cond_wait(&p->cv,&p->m));}
static void IOLockWakeup(IOLock *p,void *ev,int one){assert(!pthread_cond_broadcast(&p->cv));}
#define bzero(p,n) memset(p,0,n)
#define IOMalloc(n) malloc(n)
#define IOFree(p,n) free(p)
#define THREAD_UNINT 0
#define jiffies 10UL
#define kMillisecondScale 1000000U
static void clock_interval_to_deadline(uint32_t d,uint32_t scale,uint64_t *v){*v=(uint64_t)d*scale;}
static struct {thread_call_func_t fn;void *arg;bool pending,live;} native;
static int submissions,frees,fail_free,fail_alloc;
static thread_call_t thread_call_allocate(thread_call_func_t fn,void *arg){
    assert(!native.live);
    if(fail_alloc)return NULL;
    native.live=true;native.fn=fn;native.arg=arg;return &native;
}
static bool thread_call_enter(thread_call_t h){
    assert(h==&native && native.live && !native.pending);
    native.pending=true;submissions++;return false;
}
static bool thread_call_enter_delayed(thread_call_t h,uint64_t d){assert(d);return thread_call_enter(h);}
static bool thread_call_cancel(thread_call_t h){
    assert(h==&native && native.live);
    bool old=native.pending;native.pending=false;return old;
}
static bool thread_call_free(thread_call_t h){
    assert(h==&native && native.live && !native.pending);
    if(fail_free)return false;
    native.live=false;frees++;return true;
}
'''
cases = r'''
static struct timer_list t;
static int calls,entered,resume;
static void wait_flag(int *p){while(!__atomic_load_n(p,__ATOMIC_ACQUIRE))sched_yield();}
static void signal_flag(int *p){__atomic_store_n(p,1,__ATOMIC_RELEASE);}
static void callback(struct timer_list *timer){
    calls++;signal_flag(&entered);wait_flag(&resume);
    assert(!mod_timer(timer,2000));
}
static void *dispatch(void *arg){
    native.fn(native.arg,NULL);return NULL;
}
static void *stop(void *arg){timer_delete_sync(&t);return NULL;}
static void wait_for_stop(void){
    for(;;){
        IOLockLock(work_state_lock);bool stopping=t.canceling;IOLockUnlock(work_state_lock);
        if(stopping)return;
        sched_yield();
    }
}
static void clean(void){
    assert(!native.pending&&!native.live&&!t.call&&!timer_pending(&t)&&!t.canceling);
}
int main(void){
    work_state_lock=IOLockAlloc();
    // Legacy initialization must clear a stale canceling flag too.
    t.canceling=true;
    setup_timer(&t,NULL,123);
    assert(t.data==123);clean();
    t.canceling=true;
    timer_setup(&t,callback,0);
    clean();
    assert(!del_timer_sync(&t));clean();
    fail_alloc=1;assert(!mod_timer(&t,100));clean();fail_alloc=0;
    assert(!mod_timer(&t,100) && mod_timer(&t,200));
    assert(del_timer(&t)&&!timer_pending(&t)&&!native.pending);
    assert(!del_timer_sync(&t));clean();
    assert(!mod_timer(&t,100));
    fail_free=1;assert(del_timer_sync(&t)&&t.call&&!timer_pending(&t)&&!native.pending);
    fail_free=0;assert(!del_timer_sync(&t));clean();
    // Self-rearm before teardown is allowed and the new deadline is canceled.
    resume=1;assert(!mod_timer(&t,100));native.pending=false;dispatch(NULL);
    assert(timer_pending(&t)&&native.pending&&del_timer_sync(&t));clean();
    // A native call dequeued before entering the wrapper must be drained.
    pthread_t canceler,worker,second;
    int before=calls;assert(!mod_timer(&t,100));native.pending=false;
    assert(!pthread_create(&canceler,NULL,stop,NULL));wait_for_stop();
    struct rtw88_call *c=(struct rtw88_call*)t.call;
    for(;;){
        IOLockLock(c->lock);bool stopping=c->canceling;IOLockUnlock(c->lock);
        if(stopping)break;
        sched_yield();
    }
    dispatch(NULL);assert(!pthread_join(canceler,NULL));assert(before==calls);clean();
    // In-flight callback attempts to rearm while cancellation owns the handle.
    for(unsigned i=0;i<64;i++){
        entered=resume=0;before=frees;
        assert(!mod_timer(&t,100));native.pending=false;int count=submissions;
        assert(!pthread_create(&worker,NULL,dispatch,NULL));wait_flag(&entered);
        assert(!pthread_create(&canceler,NULL,stop,NULL));wait_for_stop();
        assert(!pthread_create(&second,NULL,stop,NULL));
        assert(!del_timer(&t)&&!mod_timer(&t,120)&&!timer_pending(&t));
        signal_flag(&resume);
        assert(!pthread_join(worker,NULL));assert(!pthread_join(canceler,NULL));
        assert(!pthread_join(second,NULL));clean();
        assert(submissions==count&&frees==before+1);
    }
    assert(!mod_timer(&t,100)&&timer_pending(&t));
    assert(del_timer_sync(&t));clean();
    IOLockFree(work_state_lock);
    puts("PASS: real thread-call wrapper, pending/dequeued/running cancellation, rearm, double stop and reuse");
}
'''
with tempfile.TemporaryDirectory() as d:
    code=pre+wrapper+'\n'+bare_header('rtw88_thread_call.h')+bare_header('linux/timer.h')+timers+cases
    exe = str(Path(d)/'timer')
    subprocess.run([os.environ.get('CC','cc'),'-std=c11','-pthread','-Wall','-Werror',
                    '-fsanitize=address,undefined','-x','c','-o',exe,'-'],
                   input=code,text=True,check=True)
    subprocess.run([exe],check=True,timeout=25,
                   env={**os.environ,'ASAN_OPTIONS':'detect_leaks=0','UBSAN_OPTIONS':'halt_on_error=1'})
