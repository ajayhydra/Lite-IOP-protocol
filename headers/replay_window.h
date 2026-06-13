#ifndef REPLAY_WINDOW_H
#define REPLAY_WINDOW_H

#include <stdint.h>


typedef struct {
    uint64_t bitmap;        // 64 frame window
    uint32_t base;          // starting seq of window
} replay_window_t;


int replay_check(replay_window_t *rw, uint32_t seq);
void replay_init(replay_window_t *rw, uint32_t start_seq);
#endif // REPLAY_WINDOW_H
