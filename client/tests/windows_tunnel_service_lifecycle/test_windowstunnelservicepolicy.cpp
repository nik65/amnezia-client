#include "platforms/windows/daemon/windowstunnelservicepolicy.h"

#ifdef NDEBUG
#error "Windows tunnel service lifecycle tests require active assertions"
#endif

#include <cassert>
#include <cstdint>
#include <string>
#include <vector>

namespace {

using amnezia::windowsTunnel::StartAttempt;

void ordinaryStopTiming() {
  using namespace amnezia::windowsTunnel;
  const auto check = [](int ready, int fail, int expected, bool ok) {
    int now = 0;
    const bool stopped = waitForOrdinaryStop(
        [&] {
          if (now == fail) return StopObservation::Failed;
          return now >= ready ? StopObservation::Stopped : StopObservation::Pending;
        },
        [&] { return now; }, [&](unsigned ms) {
          assert(ms && ms <= 1000);
          now += ms;
        });
    assert(stopped == ok && now == expected);
  };
  check(0, -1, 0, true);
  check(50, -1, 100, true);
  check(100, -1, 100, true);
  check(999, -1, 1000, true);
  check(1001, -1, 2000, true);
  check(29000, -1, 29000, true);
  check(30000, -1, 30000, false);
  check(99999, 100, 100, false);
  int now = 0;
  assert(!waitForOrdinaryStop(
      [&] { now = 30001; return StopObservation::Stopped; },
      [&] { return now; }, [](unsigned) { assert(false); }));
}

void retryAfterOwnedCleanup() {
  int attempts = 0;
  int cleanupCalls = 0;
  int backoffs = 0;
  bool cancelled = false;
  const std::string ownedService = "attempt-service";
  const std::string unrelatedService = "unrelated-service";
  std::vector<std::string> cleaned;

  const auto result = amnezia::windowsTunnel::runStartLifecycle(
      [&] {
        ++attempts;
        if (attempts == 1) {
          return StartAttempt{false, true, 1066, 3};
        }
        return StartAttempt{true, true, 0, 0};
      },
      [&] {
        ++cleanupCalls;
        cleaned.push_back(ownedService);
        return true;
      },
      [&] { ++backoffs; }, [&] { return cancelled; });

  assert(result.started);
  assert(result.cleanupConfirmed);
  assert(result.attempts == 2);
  assert(attempts == 2);
  assert(cleanupCalls == 1);
  assert(backoffs == 1);
  assert(cleaned.size() == 1 && cleaned.front() == ownedService);
  assert(unrelatedService != cleaned.front());
}

void permanentFailureIsCleanedWithoutRetry() {
  int attempts = 0;
  int cleanupCalls = 0;
  int backoffs = 0;

  const auto result = amnezia::windowsTunnel::runStartLifecycle(
      [&] {
        ++attempts;
        return StartAttempt{false, true, 1066, 7};
      },
      [&] {
        ++cleanupCalls;
        return true;
      },
      [&] { ++backoffs; }, [] { return false; });

  assert(!result.started);
  assert(result.cleanupConfirmed);
  assert(result.attempts == 1);
  assert(attempts == 1);
  assert(cleanupCalls == 1);
  assert(backoffs == 0);
}

void cancellationPreventsRetryAfterCleanup() {
  int attempts = 0;
  int cleanupCalls = 0;
  int backoffs = 0;

  const auto result = amnezia::windowsTunnel::runStartLifecycle(
      [&] {
        ++attempts;
        return StartAttempt{false, true, 1066, 3};
      },
      [&] {
        ++cleanupCalls;
        return true;
      },
      [&] { ++backoffs; }, [] { return true; });

  assert(!result.started);
  assert(result.cleanupConfirmed);
  assert(result.attempts == 1);
  assert(attempts == 1);
  assert(cleanupCalls == 1);
  assert(backoffs == 0);
}

void exhaustedBudgetDuringCleanupPreventsRetry() {
  int attempts = 0;
  int cleanupCalls = 0;
  int backoffs = 0;
  bool budgetExhausted = false;

  const auto result = amnezia::windowsTunnel::runStartLifecycle(
      [&] {
        ++attempts;
        return StartAttempt{false, true, 1066, 3};
      },
      [&] {
        ++cleanupCalls;
        budgetExhausted = true;
        return true;
      },
      [&] { ++backoffs; }, [&] { return budgetExhausted; });

  assert(!result.started);
  assert(result.cleanupConfirmed);
  assert(result.attempts == 1);
  assert(attempts == 1);
  assert(cleanupCalls == 1);
  assert(backoffs == 0);
}

void cleanupFailurePreventsRetry() {
  int attempts = 0;
  int cleanupCalls = 0;
  int backoffs = 0;

  const auto result = amnezia::windowsTunnel::runStartLifecycle(
      [&] {
        ++attempts;
        return StartAttempt{false, true, 1066, 3};
      },
      [&] {
        ++cleanupCalls;
        return false;
      },
      [&] { ++backoffs; }, [] { return false; });

  assert(!result.started);
  assert(!result.cleanupConfirmed);
  assert(result.attempts == 1);
  assert(attempts == 1);
  assert(cleanupCalls == 1);
  assert(backoffs == 0);
}

void retryFailureIsCleanedWithoutLeavingOwnedService() {
  int attempts = 0;
  int cleanupCalls = 0;
  int backoffs = 0;

  const auto result = amnezia::windowsTunnel::runStartLifecycle(
      [&] {
        ++attempts;
        return StartAttempt{false, true, 1066, attempts == 1 ? 3u : 7u};
      },
      [&] {
        ++cleanupCalls;
        return true;
      },
      [&] { ++backoffs; }, [] { return false; });

  assert(!result.started);
  assert(result.cleanupConfirmed);
  assert(result.attempts == 2);
  assert(attempts == 2);
  assert(cleanupCalls == 2);
  assert(backoffs == 1);
}

void firstErrorIsRetainedAfterRetryFailure() {
  int attempts = 0;
  int cleanupCalls = 0;
  std::vector<std::pair<std::uint32_t, std::uint32_t>> errorHistory;

  const auto result = amnezia::windowsTunnel::runStartLifecycle(
      [&] {
        ++attempts;
        const StartAttempt outcome =
            attempts == 1 ? StartAttempt{false, true, 1066, 3}
                          : StartAttempt{false, true, 1066, 7};
        errorHistory.emplace_back(outcome.win32ExitCode,
                                  outcome.serviceSpecificExitCode);
        return outcome;
      },
      [&] {
        ++cleanupCalls;
        return true;
      },
      [] {}, [] { return false; });

  assert(!result.started);
  assert(result.attempts == 2);
  assert(attempts == 2);
  assert(cleanupCalls == 2);
  assert(errorHistory.size() == 2);
  assert(errorHistory.front() == std::make_pair(1066u, 3u));
  assert(errorHistory.back() == std::make_pair(1066u, 7u));
}

void unownedFailureCannotTriggerCleanupOrRetry() {
  int attempts = 0;
  int cleanupCalls = 0;
  int backoffs = 0;

  const auto result = amnezia::windowsTunnel::runStartLifecycle(
      [&] {
        ++attempts;
        return StartAttempt{false, false, 1066, 3};
      },
      [&] {
        ++cleanupCalls;
        return true;
      },
      [&] { ++backoffs; }, [] { return false; });

  assert(!result.started);
  assert(result.cleanupConfirmed);
  assert(result.attempts == 1);
  assert(attempts == 1);
  assert(cleanupCalls == 0);
  assert(backoffs == 0);
}

}  // namespace

int main() {
  ordinaryStopTiming();
  assert(amnezia::windowsTunnel::hasTerminalStartFailure(4, 1, 1066));
  assert(amnezia::windowsTunnel::hasTerminalStartFailure(4, 1, 5));
  assert(!amnezia::windowsTunnel::hasTerminalStartFailure(4, 1, 0));
  assert(!amnezia::windowsTunnel::hasTerminalStartFailure(4, 2, 1066));
  assert(!amnezia::windowsTunnel::hasTerminalStartFailure(1, 4, 1066));
  retryAfterOwnedCleanup();
  permanentFailureIsCleanedWithoutRetry();
  cancellationPreventsRetryAfterCleanup();
  exhaustedBudgetDuringCleanupPreventsRetry();
  cleanupFailurePreventsRetry();
  retryFailureIsCleanedWithoutLeavingOwnedService();
  firstErrorIsRetainedAfterRetryFailure();
  unownedFailureCannotTriggerCleanupOrRetry();
  return 0;
}
