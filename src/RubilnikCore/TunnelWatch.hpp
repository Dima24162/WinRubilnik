#pragma once

namespace rubilnik {

class TunnelWatch {
public:
    enum class Event { None, Dropped, Restored };
    static constexpr double kGraceSeconds = 4.0;

    void reset();
    Event update(bool isVPN, bool live, bool breached, double nowSeconds);

private:
    bool wasUp_ = false;
    bool hasDownSince_ = false;
    double downSince_ = 0.0;
};

}  // namespace rubilnik
