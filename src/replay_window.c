#include <stdio.h>
#include "replay_window.h"


void replay_init(replay_window_t *rw, uint32_t start_seq) {
    rw->bitmap = 0;
    rw->base = start_seq;
}

int replay_check(replay_window_t *rw, uint32_t seq)
{
    if (seq < rw->base) {
        // too old → replayed frame
        return -1;
    }

    uint32_t diff = seq - rw->base;

    if (diff >= 64) {
        // need to slide window forward
        uint32_t shift = diff - 63;
        rw->base += shift;
        rw->bitmap >>= shift;
        diff = seq - rw->base;
    }

    uint64_t bit = (1ULL << diff);

    if (rw->bitmap & bit) {
        // duplicate packet
        return -2;
    }

    // Mark packet as received
    rw->bitmap |= bit;
    return 0;
}

