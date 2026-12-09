#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static atomic_int ready;
static volatile unsigned long spins;
static int pipe_fds[2];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t parked = PTHREAD_COND_INITIALIZER;

static void *wait_cond(void *unused)
{
    (void) unused;
    pthread_mutex_lock(&lock);
    atomic_fetch_add(&ready, 1);
    for (;;)
        pthread_cond_wait(&parked, &lock);
    return NULL;
}

static void *wait_pipe(void *unused)
{
    (void) unused;
    char byte;
    atomic_fetch_add(&ready, 1);
    (void) read(pipe_fds[0], &byte, 1);
    return NULL;
}

static void *run_cpu(void *unused)
{
    (void) unused;
    atomic_fetch_add(&ready, 1);
    for (;;)
        ++spins;
    return NULL;
}

int main(int argc, char **argv)
{
    pthread_t threads[3];
    if (pipe(pipe_fds) != 0 ||
        pthread_create(&threads[0], NULL, wait_cond, NULL) != 0 ||
        pthread_create(&threads[1], NULL, wait_pipe, NULL) != 0 ||
        pthread_create(&threads[2], NULL, run_cpu, NULL) != 0)
        return 1;
    while (atomic_load(&ready) != 3)
        sched_yield();
    usleep(200000);
    puts("THREAD_TEARDOWN_READY cond=blocked pipe=blocked cpu=running");
    fflush(stdout);
    if (argc > 1 && strcmp(argv[1], "abort") == 0)
        abort();
    exit(23);
}
