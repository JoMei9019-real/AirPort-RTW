/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#ifndef _RTW88_COMPAT_TIMER_H
#define _RTW88_COMPAT_TIMER_H

#include "types.h"
#include "jiffies.h"
#include "../iokit_shim.h"

struct timer_list {
    unsigned long  expires;   /* absolute jiffies deadline */
    void (*function)(struct timer_list *t);
    unsigned long  data;      /* legacy arg (unused in modern kernels) */
    thread_call_t  call;      /* XNU thread_call backing this timer */
    int            active;
    bool           canceling; /* protected by work_state_lock during use */
};

#define from_timer(var, callback_timer, timer_fieldname) \
    container_of(callback_timer, __typeof__(*var), timer_fieldname)
#define timer_container_of(var, callback_timer, timer_fieldname) \
    container_of(callback_timer, __typeof__(*var), timer_fieldname)

void timer_setup(struct timer_list *timer,
                 void (*func)(struct timer_list *t),
                 unsigned int flags);

static inline void setup_timer(struct timer_list *timer,
                                void (*func)(unsigned long),
                                unsigned long data)
{
    timer->data     = data;
    timer->active   = 0;
    timer->canceling = false;
    timer->call     = NULL;
    timer->function = (void (*)(struct timer_list *))func;
}

int mod_timer(struct timer_list *timer, unsigned long expires);
int del_timer_sync(struct timer_list *timer);
int del_timer(struct timer_list *timer);

static inline int timer_pending(const struct timer_list *timer)
{
    return __atomic_load_n(&timer->active, __ATOMIC_ACQUIRE);
}

int timer_delete_sync(struct timer_list *);

#endif /* _RTW88_COMPAT_TIMER_H */
