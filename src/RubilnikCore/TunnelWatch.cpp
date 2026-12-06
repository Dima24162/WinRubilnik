#include "TunnelWatch.hpp"

namespace rubilnik {

void TunnelWatch::reset() {
    wasUp_ = false;
    hasDownSince_ = false;
    downSince_ = 0.0;
}

TunnelWatch::Event TunnelWatch::update(bool isVPN, bool live, bool breached, double nowSeconds) {
    if (isVPN) {
        wasUp_ = true;
        hasDownSince_ = false;
        return breached ? Event::Restored : Event::None;
    }
    if (!live || !wasUp_ || breached) {
        wasUp_ = false;
        hasDownSince_ = false;
        return Event::None;
    }
    if (!hasDownSince_) {
        hasDownSince_ = true;
        downSince_ = nowSeconds;
        return Event::None;
    }
    if (nowSeconds - downSince_ < kGraceSeconds) {
        return Event::None;
    }
    wasUp_ = false;
    hasDownSince_ = false;
    return Event::Dropped;
}

}  // namespace rubilnik
