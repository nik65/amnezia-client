/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "windowsroutemonitor.h"

#include <QElapsedTimer>
#include <QScopeGuard>
#include <QSemaphore>
#include <QThread>
#include <QThreadPool>
#include <algorithm>
#include <set>
#include <tuple>
#include <vector>
#include <utility>

#include "leakdetector.h"
#include "logger.h"

namespace {
Logger logger("WindowsRouteMonitor");

bool isSuccessfulRouteDelete(DWORD result) {
  return result == NO_ERROR || result == ERROR_NOT_FOUND ||
         result == ERROR_FILE_NOT_FOUND;
}

bool isRouteAbsent(const MIB_IPFORWARD_ROW2& row, DWORD* status = nullptr) {
  MIB_IPFORWARD_ROW2 observed = row;
  const DWORD result = GetIpForwardEntry2(&observed);
  if (status) *status = result;
  return result == ERROR_NOT_FOUND || result == ERROR_FILE_NOT_FOUND;
}

bool isZeroIpv6Address(const IN6_ADDR& address) {
  const IN6_ADDR zero = {};
  return memcmp(&address, &zero, sizeof(IN6_ADDR)) == 0;
}

quint32 ipv4PrefixAddress(const IP_ADDRESS_PREFIX& prefix) {
  return ntohl(prefix.Prefix.Ipv4.sin_addr.S_un.S_addr);
}

quint32 ipv4Mask(int prefixLength) {
  return prefixLength == 0 ? 0 : (0xffffffffu << (32 - prefixLength));
}

bool ipv4PrefixInRange(const IP_ADDRESS_PREFIX& prefix, quint32 base,
                       int rangePrefixLength) {
  if (prefix.Prefix.si_family != AF_INET) {
    return false;
  }
  const quint32 mask = ipv4Mask(rangePrefixLength);
  return (ipv4PrefixAddress(prefix) & mask) == (base & mask);
}

bool isPrivateOrSpecialIpv4Route(const IP_ADDRESS_PREFIX& prefix) {
  return ipv4PrefixInRange(prefix, 0x00000000u, 8) ||
         ipv4PrefixInRange(prefix, 0x0a000000u, 8) ||
         ipv4PrefixInRange(prefix, 0x64400000u, 10) ||
         ipv4PrefixInRange(prefix, 0x7f000000u, 8) ||
         ipv4PrefixInRange(prefix, 0xa9fe0000u, 16) ||
         ipv4PrefixInRange(prefix, 0xac100000u, 12) ||
         ipv4PrefixInRange(prefix, 0xc0000000u, 24) ||
         ipv4PrefixInRange(prefix, 0xc0000200u, 24) ||
         ipv4PrefixInRange(prefix, 0xc0a80000u, 16) ||
         ipv4PrefixInRange(prefix, 0xc6120000u, 15) ||
         ipv4PrefixInRange(prefix, 0xc6336400u, 24) ||
         ipv4PrefixInRange(prefix, 0xcb007100u, 24) ||
         ipv4PrefixInRange(prefix, 0xe0000000u, 4) ||
         ipv4PrefixInRange(prefix, 0xf0000000u, 4);
}

bool isOnLinkRoute(const MIB_IPFORWARD_ROW2* row) {
  if (row->NextHop.si_family == AF_UNSPEC) {
    return row->Protocol == MIB_IPPROTO_LOCAL ||
           isPrivateOrSpecialIpv4Route(row->DestinationPrefix);
  }

  if (row->DestinationPrefix.Prefix.si_family == AF_INET) {
    return row->NextHop.si_family == AF_INET &&
           row->NextHop.Ipv4.sin_addr.S_un.S_addr == 0 &&
           (row->Protocol == MIB_IPPROTO_LOCAL ||
            isPrivateOrSpecialIpv4Route(row->DestinationPrefix));
  }

  if (row->DestinationPrefix.Prefix.si_family == AF_INET6) {
    return row->NextHop.si_family == AF_INET6 &&
           isZeroIpv6Address(row->NextHop.Ipv6.sin6_addr) &&
           row->Protocol == MIB_IPPROTO_LOCAL;
  }

  return true;
}
};  // namespace

// Attempt to mark routing entries that we create with a relatively
// high metric. This ensures that we can skip over routes of our own
// creation when processing route changes, and ensures that we give
// way to other routing entries.
constexpr const ULONG EXCLUSION_ROUTE_METRIC = 0x5e72;

static bool matchesExclusion(const MIB_IPFORWARD_ROW2& observed,
                             const MIB_IPFORWARD_ROW2& expected) {
  return observed.Protocol == expected.Protocol && observed.Metric == expected.Metric;
}

// A single missing lookup may race with publication. Repeat only a miss,
// starting from the exact original key. Never retry a conflicting marker,
// a denied read, a native write or the absence receipt after deletion.
static DWORD readExclusion(const MIB_IPFORWARD_ROW2& key, MIB_IPFORWARD_ROW2& observed) {
  observed = key;
  const DWORD result = GetIpForwardEntry2(&observed);
  if (result != ERROR_NOT_FOUND && result != ERROR_FILE_NOT_FOUND) return result;
  observed = key;
  return GetIpForwardEntry2(&observed);
}

bool WindowsRouteMonitor::createExclusion(MIB_IPFORWARD_ROW2* data) {
  const DWORD result = CreateIpForwardEntry2(data);
  const bool collision = result == ERROR_OBJECT_ALREADY_EXISTS;
  if (result != NO_ERROR && !collision) {
    if (!m_batchTable || !m_batchFailed)
      logger.error() << "Exclusion create rejected phase" << 1 << "status" << result;
    return false;
  }
  MIB_IPFORWARD_ROW2 observed = *data;
  const DWORD status = collision ? GetIpForwardEntry2(&observed) : readExclusion(*data, observed);
  if (status == NO_ERROR && matchesExclusion(observed, *data)) return true;
  if (collision) data->InterfaceLuid.Value = 0;  // Never claim a foreign row.
  if (!m_batchTable || !m_batchFailed) {
    const int phase = status == NO_ERROR ? 4 : (collision ? 2 : 3);
    logger.error() << "Exclusion create rejected phase" << phase << "status" << status;
  }
  return false;
}

enum class DeleteStage { Confirmed, PreRead, Ownership, Delete, PostRead, Returned, Snapshot };

// Absence must cover both on-link spellings. A family change between
// AF_UNSPEC and an all-zero gateway is not proof that a key disappeared.
static bool sameExclusionKey(const MIB_IPFORWARD_ROW2& row, const MIB_IPFORWARD_ROW2& key) {
  const auto& a = row.DestinationPrefix;
  const auto& b = key.DestinationPrefix;
  if (row.InterfaceLuid.Value != key.InterfaceLuid.Value ||
      a.Prefix.si_family != b.Prefix.si_family || a.PrefixLength != b.PrefixLength)
    return false;
  const auto& x = row.NextHop;
  const auto& y = key.NextHop;
  if (a.Prefix.si_family == AF_INET) {
    if (ipv4PrefixAddress(a) != ipv4PrefixAddress(b)) return false;
    const auto gateway = [](const SOCKADDR_INET& hop) {
      return hop.si_family == AF_UNSPEC ? ULONG(0) : hop.Ipv4.sin_addr.s_addr;
    };
    return gateway(x) == gateway(y);
  }
  if (memcmp(&a.Prefix.Ipv6.sin6_addr, &b.Prefix.Ipv6.sin6_addr, sizeof(IN6_ADDR))) return false;
  if (x.si_family == AF_UNSPEC) return y.si_family == AF_UNSPEC || isZeroIpv6Address(y.Ipv6.sin6_addr);
  if (y.si_family == AF_UNSPEC) return isZeroIpv6Address(x.Ipv6.sin6_addr);
  return !memcmp(&x.Ipv6.sin6_addr, &y.Ipv6.sin6_addr, sizeof(IN6_ADDR));
}

// Two point misses do not prove absence when the same lookup is stale.
// A snapshot may veto cleanup, never authorize a delete.
static DWORD checkMissingExclusion(const MIB_IPFORWARD_ROW2& key, DWORD missing) {
  PMIB_IPFORWARD_TABLE2 table = nullptr;
  const DWORD status = GetIpForwardTable2(AF_UNSPEC, &table);
  if (status != NO_ERROR || !table)
    return isSuccessfulRouteDelete(status) ? ERROR_INVALID_DATA : status;
  auto release = qScopeGuard([&] { FreeMibTable(table); });
  for (ULONG i = 0; i < table->NumEntries; ++i)
    if (sameExclusionKey(table->Table[i], key)) return ERROR_RETRY;
  return missing;
}

static DWORD deleteExclusion(const MIB_IPFORWARD_ROW2* data, DeleteStage* stage = nullptr) {
  if (!data->InterfaceLuid.Value) return NO_ERROR;
  MIB_IPFORWARD_ROW2 observed;
  const DWORD result = readExclusion(*data, observed);
  if (result != NO_ERROR) {
    if (stage) *stage = DeleteStage::PreRead;
    else if (isSuccessfulRouteDelete(result)) return checkMissingExclusion(*data, result);
    return result;
  }
  if (!matchesExclusion(observed, *data)) {
    if (stage) *stage = DeleteStage::Ownership;
    return ERROR_INVALID_DATA;
  }
  if (stage) *stage = DeleteStage::Delete;
  return DeleteIpForwardEntry2(data);
}

// Per-stop evidence only. Snapshots admit a lookup method, never a deletion.
namespace shutdown14 {
using Row = MIB_IPFORWARD_ROW2;
using Path = std::tuple<quint64, ULONG, ULONG>;
using Route = std::tuple<quint64, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG>;
using Source = std::tuple<quint64, ULONG, ULONG, ULONG, ULONG>;
struct Snapshot {
  std::vector<Route> routes;
  std::vector<Source> sources;
  bool validSource(const Row& row, ULONG ip) const {
    const auto start = std::lower_bound(sources.begin(), sources.end(),
        Source{row.InterfaceLuid.Value, row.InterfaceIndex, ip, 0, 0});
    for (auto it = start; it != sources.end(); ++it) {
      const auto [luid, index, addr, dad, skip] = *it;
      if (luid != row.InterfaceLuid.Value || index != row.InterfaceIndex || (ip && addr != ip)) break;
      if (addr && dad == IpDadStatePreferred && !skip) return true;
    }
    return false;
  }
};
struct Slot {
  bool eligible{}, sampled{}, probed{}, fast{}, exact{}, changed{}, conflict{};
  DWORD error{}, bestStatus{};
  ULONG index{};
  bool check(const Row& row, const Row& key) {
    if (!sameExclusionKey(row, key)) return false;
    if (!matchesExclusion(row, key)) conflict = true;
    return !conflict && row.NextHop.si_family == AF_INET && row.InterfaceIndex == index;
  }
  bool best(const Row& key, const Snapshot& snapshot) {
    NET_LUID luid = key.InterfaceLuid;
    SOCKADDR_INET src{}, dst = key.DestinationPrefix.Prefix;
    Row row{};
    bestStatus = GetBestRoute2(&luid, 0, nullptr, &dst, 0, &row, &src);
    if (bestStatus) {
      if (!isSuccessfulRouteDelete(bestStatus) && bestStatus != ERROR_NOT_SUPPORTED)
        error = bestStatus;
      return false;
    }
    return check(row, key) && src.si_family == AF_INET && src.Ipv4.sin_addr.s_addr &&
           snapshot.validSource(row, src.Ipv4.sin_addr.s_addr);
  }
};

struct Plan {
  const std::atomic_int& pending;
  const std::atomic<quint64>& tagged;
  std::vector<Slot> slots14;
  Snapshot verified;
  unsigned flags = 1, snapshotMask{}, sampled{}, matched{};
  size_t eligible{};
  DWORD routeStatus[2]{}, sourceStatus[2]{}, sampleError{}, hardError{};
  int pendingBefore{}, pendingAfter{};
  quint64 taggedBefore{}, taggedAfter{};

  bool snapshot(Snapshot& out, int pass, const Row* rows,
                const QHash<IPAddress, qsizetype>& index) {
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    PMIB_UNICASTIPADDRESS_TABLE sources = nullptr;
    auto release = qScopeGuard([&] {
      if (table) FreeMibTable(table);
      if (sources) FreeMibTable(sources);
    });
    sourceStatus[pass] = GetUnicastIpAddressTable(AF_INET, &sources);
    snapshotMask |= 2u << (pass * 2);
    if (!sourceStatus[pass] && sources) {
      routeStatus[pass] = GetIpForwardTable2(AF_INET, &table);
      snapshotMask |= 1u << (pass * 2);
    }
    for (DWORD code : {routeStatus[pass], sourceStatus[pass]}) {
      if (code && code != ERROR_NOT_SUPPORTED && !hardError)
        hardError = isSuccessfulRouteDelete(code) ? ERROR_INVALID_DATA : code;
    }
    if (routeStatus[pass] || sourceStatus[pass] || !table || !sources) {
      flags |= 2;
      return false;
    }
    for (ULONG i = 0; i < sources->NumEntries; ++i) {
      const auto& r = sources->Table[i];
      if (r.Address.si_family != AF_INET) flags |= 4;
      out.sources.emplace_back(r.InterfaceLuid.Value, r.InterfaceIndex, r.Address.Ipv4.sin_addr.s_addr,
                               r.DadState, r.SkipAsSource);
    }
    std::sort(out.sources.begin(), out.sources.end());
    std::vector<unsigned> seen(slots14.size()), owned(slots14.size());
    for (ULONG i = 0; i < table->NumEntries; ++i) {
      const auto& r = table->Table[i];
      const auto& ip = r.DestinationPrefix;
      if (ip.Prefix.si_family != AF_INET || ip.PrefixLength > 32) { flags |= 4; continue; }
      out.routes.emplace_back(r.InterfaceLuid.Value, r.InterfaceIndex, ipv4PrefixAddress(ip),
          ip.PrefixLength, r.NextHop.si_family, r.NextHop.Ipv4.sin_addr.s_addr, r.Protocol, r.Metric);
      if (ip.PrefixLength != 32) continue;
      auto it = index.constFind(IPAddress(QHostAddress(ipv4PrefixAddress(ip)), 32));
      if (it == index.cend()) continue;
      const auto k = it.value();
      auto& slot = slots14[k];
      if (!slot.eligible) continue;
      if (!pass && !seen[k]) slot.index = r.InterfaceIndex;
      ++seen[k];
      if (sameExclusionKey(r, rows[k]) && ++owned[k] > 1) slot.conflict = true;
      if (!slot.check(r, rows[k]) || !r.InterfaceIndex || !out.validSource(r, 0)) flags |= 4;
    }
    for (size_t k = 0; k < seen.size(); ++k)
      if (slots14[k].eligible && seen[k] != 1) flags |= 4;
    std::sort(out.routes.begin(), out.routes.end());
    return true;
  }

  void prepare(bool ready, quint64 tunnel, const Row* rows, qsizetype hosts,
               const QHash<IPAddress, qsizetype>& index) {
    std::vector<size_t> order;
    for (qsizetype i=0; i<hosts; ++i) {
      if (rows[i].InterfaceLuid.Value == tunnel || rows[i].NextHop.si_family != AF_INET ||
          !rows[i].NextHop.Ipv4.sin_addr.s_addr) continue;
      slots14[i].eligible = true;
      order.push_back(i);
    }
    eligible = order.size();
    if (!ready || eligible <= 256) return;
    flags = 0;
    pendingBefore = pending.load(std::memory_order_acquire);
    taggedBefore = tagged.load(std::memory_order_acquire);
    if (snapshot(verified, 0, rows, index) && !flags) {
      std::sort(order.begin(), order.end(), [rows](size_t a, size_t b) {
        return ipv4PrefixAddress(rows[a].DestinationPrefix) < ipv4PrefixAddress(rows[b].DestinationPrefix);
      });
      std::set<Path> paths;
      std::vector<size_t> sample;
      for (auto i : order) {
        if (paths.emplace(rows[i].InterfaceLuid.Value, slots14[i].index,
                          rows[i].NextHop.Ipv4.sin_addr.s_addr).second) sample.push_back(i);
      }
      if (sample.size() > 32) flags |= 4;
      if (!flags) {
        for (size_t j=0; sample.size()<32 && j<32; ++j) {
          const auto k = order[j*(eligible-1)/31];
          if (std::find(sample.begin(), sample.end(), k) == sample.end()) sample.push_back(k);
        }
        for (auto i : sample) {
          auto& slot = slots14[i];
          ++sampled;
          slot.sampled = true;
          const bool ok = slot.best(rows[i], verified);
          Row exact = rows[i];
          const DWORD status = GetIpForwardEntry2(&exact);
          if (!sampleError) sampleError = slot.bestStatus ? slot.bestStatus : status;
          if (!isSuccessfulRouteDelete(status)) slot.error = status;
          const bool same = !status && slot.check(exact, rows[i]);
          if (same && ok) ++matched;
          else flags |= 8;
          slot.bestStatus = NO_ERROR;
        }
      }
      Snapshot after;
      if (snapshot(after, 1, rows, index) &&
          (after.routes != verified.routes || after.sources != verified.sources)) flags |= 16;
    }
    pendingAfter = pending.load(std::memory_order_acquire);
    taggedAfter = tagged.load(std::memory_order_acquire);
    if (pendingBefore != pendingAfter) flags |= 32;
    if (taggedBefore != taggedAfter) flags |= 64;
  }

  DWORD remove(size_t i, const Row& key, DeleteStage& stage) {
    auto& slot = slots14[i];
    if (hardError && slot.eligible) slot.error = hardError;
    if (!flags && slot.eligible) {
      const auto p = pending.load(std::memory_order_acquire);
      const auto t = tagged.load(std::memory_order_acquire);
      slot.probed = true;
      const bool ok = slot.best(key, verified);
      slot.changed = t != tagged.load(std::memory_order_acquire) ||
                     p != pending.load(std::memory_order_acquire);
      if (ok && !slot.changed) {
        slot.fast = true;
        stage = DeleteStage::Delete;
        return DeleteIpForwardEntry2(&key);
      }
    }
    if (slot.error || slot.conflict) {
      stage = slot.error ? DeleteStage::PreRead : DeleteStage::Ownership;
      return slot.error ? slot.error : ERROR_INVALID_DATA;
    }
    slot.exact = true;
    return deleteExclusion(&key, &stage);
  }
};
} // namespace shutdown14

// Both route selection and capture ignore the tunnel and our exclusion rows.
// Compact only these private IP Helper snapshots, preserving tie-break order.
// Otherwise final validation scans every owned bypass for every other bypass.
static void keepPhysicalRows(PMIB_IPFORWARD_TABLE2 table, quint64 tunnelLuid) {
  ULONG count = 0;
  for (ULONG i = 0; i < table->NumEntries; ++i) {
    const auto& row = table->Table[i];
    if (row.InterfaceLuid.Value == tunnelLuid ||
        (row.Protocol == MIB_IPPROTO_NETMGMT && row.Metric == EXCLUSION_ROUTE_METRIC))
      continue;
    if (count != i) table->Table[count] = row;
    ++count;
  }
  table->NumEntries = count;
}

// Called by the kernel on route changes - perform some basic filtering and
// invoke the routeChanged slot to do the real work.
static void routeChangeCallback(PVOID context, PMIB_IPFORWARD_ROW2 row,
                                MIB_NOTIFICATION_TYPE type) {
  WindowsRouteMonitor* monitor = (WindowsRouteMonitor*)context;
  Q_UNUSED(type);

  if (row != nullptr) {
    // Ignore route changes that we created.
    if ((row->Protocol == MIB_IPPROTO_NETMGMT) &&
        (row->Metric == EXCLUSION_ROUTE_METRIC)) {
      // Still suppress our own notifications for normal route reconciliation.
      // A tagged deletion during a snapshot must not go unnoticed, however.
      monitor->noteExclusionChange();
      return;
    }
    if (monitor->getLuid() == row->InterfaceLuid.Value) {
      return;
    }
  }

  monitor->notifyRouteChanged();
}

// Perform prefix matching comparison on IP addresses in host order.
static int prefixcmp(const void* a, const void* b, size_t bits) {
  size_t bytes = bits / 8;
  if (bytes > 0) {
    int diff = memcmp(a, b, bytes);
    if (diff != 0) {
      return diff;
    }
  }

  if (bits % 8) {
    quint8 avalue = *((const quint8*)a + bytes) >> (8 - bits % 8);
    quint8 bvalue = *((const quint8*)b + bytes) >> (8 - bits % 8);
    return avalue - bvalue;
  }

  return 0;
}

WindowsRouteMonitor::WindowsRouteMonitor(quint64 luid, QObject* parent)
    : QObject(parent), m_luid(luid) {
  MZ_COUNT_CTOR(WindowsRouteMonitor);
  logger.debug() << "WindowsRouteMonitor created.";

  m_routeChangeTimer.setSingleShot(true);
  m_routeChangeTimer.setInterval(300);
  connect(&m_routeChangeTimer, &QTimer::timeout,
          this, &WindowsRouteMonitor::processRouteChanges);

  if (NotifyRouteChange2(AF_UNSPEC, routeChangeCallback, this, FALSE, &m_routeHandle) != NO_ERROR)
    m_routeHandle = INVALID_HANDLE_VALUE;
}

WindowsRouteMonitor::~WindowsRouteMonitor() {
  MZ_COUNT_DTOR(WindowsRouteMonitor);
  if (m_routeHandle && m_routeHandle != INVALID_HANDLE_VALUE)
    CancelMibChangeNotify2(m_routeHandle);
  if (m_batchTable) FreeMibTable(m_batchTable);

  flushRouteTable(m_exclusionRoutes);
  flushRouteTable(m_clonedRoutes);
  for (auto data : m_exclusionRoutes) delete data;
  for (auto data : m_clonedRoutes) delete data;
  m_exclusionRoutes.clear();
  m_clonedRoutes.clear();
  logger.debug() << "WindowsRouteMonitor destroyed.";
}

bool WindowsRouteMonitor::updateInterfaceMetrics(int family) {
  PMIB_IPINTERFACE_TABLE table;
  DWORD result = GetIpInterfaceTable(family, &table);
  if (result != NO_ERROR) {
    logger.warning() << "Failed to retrive interface table." << result;
    return false;
  }
  auto guard = qScopeGuard([&] { FreeMibTable(table); });

  // Flush the list of interfaces that are valid for routing.
  if ((family == AF_INET) || (family == AF_UNSPEC)) {
    m_interfaceMetricsIpv4.clear();
  }
  if ((family == AF_INET6) || (family == AF_UNSPEC)) {
    m_interfaceMetricsIpv6.clear();
  }

  // Rebuild the list of interfaces that are valid for routing.
  for (ULONG i = 0; i < table->NumEntries; i++) {
    MIB_IPINTERFACE_ROW* row = &table->Table[i];
    if (row->InterfaceLuid.Value == m_luid) {
      continue;
    }
    if (!row->Connected) {
      continue;
    }

    if (row->Family == AF_INET) {
      logger.debug() << "Interface" << row->InterfaceIndex
                     << "is valid for IPv4 routing";
      m_interfaceMetricsIpv4[row->InterfaceLuid.Value] = row->Metric;
    }
    if (row->Family == AF_INET6) {
      logger.debug() << "Interface" << row->InterfaceIndex
                     << "is valid for IPv6 routing";
      m_interfaceMetricsIpv6[row->InterfaceLuid.Value] = row->Metric;
    }
  }
  return true;
}

bool WindowsRouteMonitor::updateExclusionRoute(MIB_IPFORWARD_ROW2* data,
                                               void* ptable, bool verifyOnly, bool ipv4Verified) {
  PMIB_IPFORWARD_TABLE2 table = reinterpret_cast<PMIB_IPFORWARD_TABLE2>(ptable);
  SOCKADDR_INET nexthop = {};
  quint64 bestLuid = 0;
  int bestMatch = -1;
  ULONG bestMetric = ULONG_MAX;

  nexthop.si_family = data->DestinationPrefix.Prefix.si_family;
  for (ULONG i = 0; i < table->NumEntries; i++) {
    MIB_IPFORWARD_ROW2* row = &table->Table[i];
    // Ignore routes into the VPN interface.
    if (row->InterfaceLuid.Value == m_luid) {
      continue;
    }
    if (row->DestinationPrefix.PrefixLength < bestMatch) {
      continue;
    }
    // Ignore routes of our own creation.
    if ((row->Protocol == data->Protocol) && (row->Metric == data->Metric)) {
      continue;
    }

    // Check if the routing table entry matches the destination.
    if (!routeContainsDest(&row->DestinationPrefix, &data->DestinationPrefix)) {
      continue;
    }

    // Compute the combined interface and routing metric.
    ULONG routeMetric = row->Metric;
    if (data->DestinationPrefix.Prefix.si_family == AF_INET6) {
      if (!m_interfaceMetricsIpv6.contains(row->InterfaceLuid.Value)) {
        continue;
      }
      routeMetric += m_interfaceMetricsIpv6[row->InterfaceLuid.Value];
    } else if (data->DestinationPrefix.Prefix.si_family == AF_INET) {
      if (!m_interfaceMetricsIpv4.contains(row->InterfaceLuid.Value)) {
        continue;
      }
      routeMetric += m_interfaceMetricsIpv4[row->InterfaceLuid.Value];
    } else {
      // Unsupported destination address family.
      continue;
    }
    if (routeMetric < row->Metric) {
      routeMetric = ULONG_MAX;
    }

    // Prefer routes with lower metric if we find multiple matches
    // with the same prefix length.
    if ((row->DestinationPrefix.PrefixLength == bestMatch) &&
        (routeMetric >= bestMetric)) {
      continue;
    }

    // If we got here, then this is the longest prefix match so far.
    memcpy(&nexthop, &row->NextHop, sizeof(SOCKADDR_INET));
    bestMatch = row->DestinationPrefix.PrefixLength;
    bestMetric = routeMetric;
    if (bestMatch == data->DestinationPrefix.PrefixLength) {
      bestLuid = 0;  // Don't write to the table if we find an exact match.
    } else {
      bestLuid = row->InterfaceLuid.Value;
    }
  }

  if (bestMatch < 0) {
    logger.error() << "No physical route available for exclusion";
    return false;
  }

  // A changed gateway requires a fresh transaction. Never silently migrate
  // an unchanged route during validation: it is outside the caller's undo set.
  if (verifyOnly) {
    if (data->InterfaceLuid.Value != bestLuid ||
        memcmp(&nexthop, &data->NextHop, sizeof(SOCKADDR_INET)) != 0) return false;
    if (!bestLuid) return true;  // Exact physical match in this fresh snapshot.
    if (ipv4Verified && data->DestinationPrefix.Prefix.si_family == AF_INET) return true;
    MIB_IPFORWARD_ROW2 observed = *data;
    return GetIpForwardEntry2(&observed) == NO_ERROR && matchesExclusion(observed, *data);
  }

  // A matching cached row is not an OS receipt. Recheck it after failed writes
  // and after external route changes before acknowledging this bypass.
  if (data->InterfaceLuid.Value == bestLuid &&
      memcmp(&nexthop, &data->NextHop, sizeof(SOCKADDR_INET)) == 0) {
    if (bestLuid == 0) return true; // an existing physical route is authoritative
    MIB_IPFORWARD_ROW2 observed = *data;
    const DWORD result = GetIpForwardEntry2(&observed);
    if (result == NO_ERROR) return matchesExclusion(observed, *data);
    if (result != ERROR_NOT_FOUND && result != ERROR_FILE_NOT_FOUND) return false;
    // This key was already tracked. A failed collision probe must not erase
    // its cleanup descriptor. Any later delete will verify ownership anew.
    auto candidate = *data;
    return createExclusion(&candidate);
  }

  // Delete the previous routing table entry, if any.
  if (data->InterfaceLuid.Value != 0) {
    DWORD result = deleteExclusion(data);
    if (!isSuccessfulRouteDelete(result)) {
      logger.error() << "Failed to delete route:" << result;
      return false;
    }
    if (!isRouteAbsent(*data)) {
      logger.error() << "Failed to confirm route deletion before update";
      return false;
    }
  }

  // Update the routing table entry.
  data->InterfaceLuid.Value = bestLuid;
  memcpy(&data->NextHop, &nexthop, sizeof(SOCKADDR_INET));
  return !data->InterfaceLuid.Value || createExclusion(data);
}

// static
bool WindowsRouteMonitor::routeContainsDest(const IP_ADDRESS_PREFIX* route,
                                            const IP_ADDRESS_PREFIX* dest) {
  if (route->Prefix.si_family != dest->Prefix.si_family) {
    return false;
  }
  if (route->PrefixLength > dest->PrefixLength) {
    return false;
  }
  if (route->Prefix.si_family == AF_INET) {
    return prefixcmp(&route->Prefix.Ipv4.sin_addr, &dest->Prefix.Ipv4.sin_addr,
                     route->PrefixLength) == 0;
  } else if (route->Prefix.si_family == AF_INET6) {
    return prefixcmp(&route->Prefix.Ipv6.sin6_addr,
                     &dest->Prefix.Ipv6.sin6_addr, route->PrefixLength) == 0;
  } else {
    return false;
  }
}

// static
QHostAddress WindowsRouteMonitor::prefixToAddress(
    const IP_ADDRESS_PREFIX* dest) {
  if (dest->Prefix.si_family == AF_INET6) {
    return QHostAddress(dest->Prefix.Ipv6.sin6_addr.s6_addr);
  } else if (dest->Prefix.si_family == AF_INET) {
    quint32 addr = htonl(dest->Prefix.Ipv4.sin_addr.s_addr);
    return QHostAddress(addr);
  } else {
    return QHostAddress();
  }
}

bool WindowsRouteMonitor::isRouteExcluded(const IP_ADDRESS_PREFIX* dest) const {
  auto i = m_exclusionRoutes.constBegin();
  while (i != m_exclusionRoutes.constEnd()) {
    const MIB_IPFORWARD_ROW2* row = i.value();
    if (!m_retiring.contains(i.key()) && routeContainsDest(&row->DestinationPrefix, dest)) {
      return true;
    }
    i++;
  }
  return false;
}

bool WindowsRouteMonitor::updateCapturedRoutes(int family) {
  if (!m_defaultRouteCapture) {
    return true;
  }

  PMIB_IPFORWARD_TABLE2 table;
  DWORD error = GetIpForwardTable2(family, &table);
  if (error == NO_ERROR) {
    const bool updated = updateCapturedRoutes(family, table);
    FreeMibTable(table);
    return updated;
  } else {
    logger.error() << "Failed to fetch routing table:" << error;
  }
  return false;
}

bool WindowsRouteMonitor::updateCapturedRoutes(int family, void* ptable, bool verifyOnly) {
  PMIB_IPFORWARD_TABLE2 table = reinterpret_cast<PMIB_IPFORWARD_TABLE2>(ptable);
  if (!m_defaultRouteCapture) {
    return true;
  }
  QSet<IPAddress> verified;
  bool updated = true;

  for (ULONG i = 0; i < table->NumEntries; i++) {
    MIB_IPFORWARD_ROW2* row = &table->Table[i];
    // Ignore routes into the VPN interface.
    if (row->InterfaceLuid.Value == m_luid) {
      continue;
    }
    // Ignore the default route
    if (row->DestinationPrefix.PrefixLength == 0) {
      continue;
    }
    // Ignore routes of our own creation.
    if ((row->Protocol == MIB_IPPROTO_NETMGMT) &&
        (row->Metric == EXCLUSION_ROUTE_METRIC)) {
      continue;
    }
    // Connected/on-link routes already belong to their physical interface.
    // Cloning them into the VPN pollutes the Windows table and can override
    // local DNS/LAN routing while site split tunneling is being applied.
    if (isOnLinkRoute(row)) {
      continue;
    }
    // Ignore routes which should be excluded.
    if (isRouteExcluded(&row->DestinationPrefix)) {
      continue;
    }
    QHostAddress destination = prefixToAddress(&row->DestinationPrefix);
    if (destination.isLoopback() || destination.isBroadcast() ||
        destination.isLinkLocal() || destination.isMulticast()) {
      continue;
    }

    // If we get here, this route should be cloned.
    IPAddress prefix(destination, row->DestinationPrefix.PrefixLength);
    MIB_IPFORWARD_ROW2* data = m_clonedRoutes.value(prefix, nullptr);
    if (verifyOnly) {
      if (!data) return false;
      if (verified.contains(prefix)) continue;
      MIB_IPFORWARD_ROW2 observed = *data;
      if (GetIpForwardEntry2(&observed) != NO_ERROR ||
          !sameExclusionKey(observed, *data) || !matchesExclusion(observed, *data))
        return false;
      verified.insert(prefix);
      continue;
    }
    if (data != nullptr) {
      // Count the number of matching entries in the main table.
      data->Age++;
      continue;
    }
    logger.debug() << "Capturing route to" << prefix.toString();

    // Clone the route and direct it into the VPN tunnel.
    data = new MIB_IPFORWARD_ROW2;
    InitializeIpForwardEntry(data);
    data->InterfaceLuid.Value = m_luid;
    data->DestinationPrefix = row->DestinationPrefix;
    data->NextHop.si_family = data->DestinationPrefix.Prefix.si_family;

    // Set the rest of the flags for a static route.
    data->ValidLifetime = 0xffffffff;
    data->PreferredLifetime = 0xffffffff;
    data->Metric = 0;
    data->Protocol = MIB_IPPROTO_NETMGMT;
    data->Loopback = false;
    data->AutoconfigureAddress = false;
    data->Publish = false;
    data->Immortal = false;
    data->Age = 0;

    // Route this traffic into the VPN tunnel.
    DWORD result = CreateIpForwardEntry2(data);
    if (result != NO_ERROR && result != ERROR_OBJECT_ALREADY_EXISTS) {
      logger.error() << "Failed to update route:" << result;
      delete data;
      updated = false;
      continue;
    }

    // A successful create (or an already-existing row) is not an OS receipt.
    // Keep the clone only after the route can be read back, otherwise a later
    // scan could treat a missing route as installed and never retry it.
    MIB_IPFORWARD_ROW2 observed = *data;
    if (GetIpForwardEntry2(&observed) != NO_ERROR) {
      logger.error() << "Failed to confirm captured route for"
                     << prefix.toString();
      delete data;
      updated = false;
      continue;
    }

    if (result == ERROR_OBJECT_ALREADY_EXISTS) {
      logger.warning() << "Adopting existing captured route for"
                       << prefix.toString();
    }
    m_clonedRoutes.insert(prefix, data);
    data->Age++;
  }

  if (verifyOnly) return verified.size() == m_clonedRoutes.size();

  // Finally scan for any routes which were removed from the table. We do this
  // by reusing the age field to count the number of matching entries in the
  // main table.
  auto i = m_clonedRoutes.begin();
  while (i != m_clonedRoutes.end()) {
    MIB_IPFORWARD_ROW2* data = i.value();
    if (data->Age > 0) {
      // Entry is in use, don't delete it.
      data->Age = 0;
      i++;
      continue;
    }
    if ((family != AF_UNSPEC) &&
        (data->DestinationPrefix.Prefix.si_family != family)) {
      // We are not processing updates to this address family.
      i++;
      continue;
    }

    logger.debug() << "Removing route capture for" << i.key().toString();

    // Otherwise, this route is no longer in use.
    DWORD result = DeleteIpForwardEntry2(data);
    if (!isSuccessfulRouteDelete(result)) {
      logger.error() << "Failed to delete route:" << result;
      updated = false;
      ++i;
      continue;
    }
    if (!isRouteAbsent(*data)) {
      logger.error() << "Failed to confirm captured route deletion for"
                     << i.key().toString();
      updated = false;
      ++i;
      continue;
    }
    delete data;
    i = m_clonedRoutes.erase(i);
  }
  return updated;
}

bool WindowsRouteMonitor::beginExclusionBatch() {
  if (QThread::currentThread() != thread() || m_batchTable) return false;
  PMIB_IPFORWARD_TABLE2 table = nullptr;
  if (GetIpForwardTable2(AF_UNSPEC, &table) != NO_ERROR) return false;
  if (!updateInterfaceMetrics(AF_UNSPEC)) {
    FreeMibTable(table);
    return false;
  }
  keepPhysicalRows(table, m_luid);
  m_batchTable = table;
  m_batchFailed = false;
  return true;
}

// Index only the IPv4 prefixes actually owned by this monitor. No-LUID
// entries represent exact physical routes, verified by the normal path.
// A second row for an owned prefix is ambiguous, even on another interface.
bool WindowsRouteMonitor::verifyIpv4Snapshot(const MIB_IPFORWARD_TABLE2* table) const {
  const auto key = [](const IP_ADDRESS_PREFIX& p) {
    return (quint64(ipv4PrefixAddress(p)) << 8) | p.PrefixLength;
  };
  QHash<quint64, const MIB_IPFORWARD_ROW2*> wanted;
  wanted.reserve(m_exclusionRoutes.size());
  for (const auto* row : m_exclusionRoutes) {
    if (!row->InterfaceLuid.Value || row->DestinationPrefix.Prefix.si_family != AF_INET) continue;
    const auto k = key(row->DestinationPrefix);
    if (wanted.contains(k)) return false;
    wanted.insert(k, row);
  }
  // A previously deleted key may have returned after its absence receipt.
  QHash<quint64, const MIB_IPFORWARD_ROW2*> removed;
  for (const auto& row : m_batchDeleted) {
    if (row.DestinationPrefix.Prefix.si_family == AF_INET)
      removed.insert(key(row.DestinationPrefix), &row);
  }
  auto remaining = wanted.size();
  for (ULONG i = 0; i < table->NumEntries; ++i) {
    const auto& row = table->Table[i];
    if (row.DestinationPrefix.Prefix.si_family != AF_INET) continue;
    const auto k = key(row.DestinationPrefix);
    const auto* deleted = removed.value(k, nullptr);
    if (deleted && sameExclusionKey(row, *deleted)) return false;
    auto it = wanted.find(k);
    if (it == wanted.end()) continue;
    const auto* expected = it.value();
    if (!expected || row.InterfaceLuid.Value != expected->InterfaceLuid.Value ||
        row.NextHop.si_family != expected->NextHop.si_family ||
        row.NextHop.Ipv4.sin_addr.s_addr != expected->NextHop.Ipv4.sin_addr.s_addr ||
        !matchesExclusion(row, *expected)) return false;
    it.value() = nullptr;
    --remaining;
  }
  return remaining == 0;
}

bool WindowsRouteMonitor::confirmIpv4Exclusions() const {
  // This later receipt covers the interval spent on path and capture checks.
  // A delayed notification from one of our writes need not mean a mismatch.
  // Retry the read once, then use the original per-key receipts on contention.
  for (int attempt = 0; attempt < 2; ++attempt) {
    const auto revision = m_exclusionChanges.load(std::memory_order_acquire);
    PMIB_IPFORWARD_TABLE2 last = nullptr;
    if (GetIpForwardTable2(AF_INET, &last) != NO_ERROR) break;
    auto release = qScopeGuard([&] { FreeMibTable(last); });
    if (!verifyIpv4Snapshot(last)) return false;
    if (revision == m_exclusionChanges.load(std::memory_order_acquire)) return true;
  }
  for (const auto* data : m_exclusionRoutes) {
    if (!data->InterfaceLuid.Value || data->DestinationPrefix.Prefix.si_family != AF_INET) continue;
    MIB_IPFORWARD_ROW2 observed = *data;
    if (GetIpForwardEntry2(&observed) != NO_ERROR || !matchesExclusion(observed, *data)) return false;
  }
  for (const auto& row : m_batchDeleted) {
    if (row.DestinationPrefix.Prefix.si_family == AF_INET && !isRouteAbsent(row)) return false;
  }
  return true;
}

WindowsRouteMonitor::ReadbackBudget::ReadbackBudget(
    const QStringList& before, const QStringList& after) {
  // Mirror the client's replace classification using canonical managed routes,
  // not the physical table (which includes e.g. the endpoint). Both forward
  // and undo phases share the same service-side limit for additional reads.
  constexpr int limit = 256;
  bool large = before.size() > limit || after.size() > limit;
  if (!large) {
    QSet<QString> removed(before.cbegin(), before.cend());
    int added = 0;
    for (const auto& route : after) {
      if (!removed.remove(route)) ++added;
    }
    large = added + removed.size() > limit;
  }
  request = QDeadlineTimer(large ? 60000 : 5000, Qt::PreciseTimer);
  phaseMs = large ? 2000 : 250;
}

bool WindowsRouteMonitor::finishExclusionBatch(const ReadbackBudget* budget) {
  if (QThread::currentThread() != thread() || !m_batchTable) return false;
  FreeMibTable(m_batchTable);
  m_batchTable = nullptr;
  // A point deletion is provisional until the whole phase is confirmed.
  // On failure retain each exact key for explicit rollback or cleanup only.
  auto reject = [&](int phase, DWORD status = NO_ERROR) {
    for (auto it = m_batchDeleted.cbegin(); it != m_batchDeleted.cend(); ++it) {
      m_exclusionRoutes.insert(it.key(), new MIB_IPFORWARD_ROW2(it.value()));
      m_retiring.insert(it.key());
    }
    logger.error() << "Exclusion finish rejected phase" << phase << "status" << status;
    return false;
  };
  auto cleanup = qScopeGuard([&] { m_batchDeleted.clear(); });
  // One bounded record per phase instead of synchronously flushing thousands
  // of addresses to the log while the requesting client waits for its ACK.
  logger.debug() << "Checking exclusion batch, tracked" << int(m_exclusionRoutes.size())
                 << "removed" << int(m_batchDeleted.size()) << "write failure" << int(m_batchFailed);
  if (m_batchFailed) return reject(1);
  if (!m_retiring.isEmpty()) return reject(10);

  // Route notifications may arrive after the writes that caused them. Never
  // guess their origin or consume them here. Retry only an otherwise complete
  // receipt. A failed API call or a changed route still fails immediately.
  // A retry must not replay the writes or modify the captured route set.
  constexpr int maxRetries = 5;
  const qint64 retryBudgetMs = budget ? budget->phaseMs : 250;
  QElapsedTimer elapsed;
  const auto expired = [&] {
    return elapsed.elapsed() >= retryBudgetMs || (budget && budget->request.hasExpired());
  };
  for (int attempt = 0; attempt <= maxRetries; ++attempt) {
    if (attempt) {
      if (attempt == 1) elapsed.start();
      // Rapid snapshots can all land inside the same notification burst.
      // Back off for at most 2+4+8+16+32 ms of requested sleep per phase.
      // Do not pump events or re-enter teardown during a transaction.
      const int delayMs = 2 << (attempt - 1);
      if (elapsed.elapsed() + delayMs >= retryBudgetMs ||
          (budget && budget->request.remainingTime() <= delayMs)) break;
      QThread::msleep(delayMs);
      if (expired()) break;
    }
    const auto tagged = m_exclusionChanges.load(std::memory_order_acquire);
    const auto pending = m_pendingRouteChanges.load(std::memory_order_acquire);
    PMIB_IPFORWARD_TABLE2 fresh = nullptr;
    const DWORD status = GetIpForwardTable2(AF_UNSPEC, &fresh);
    if (status != NO_ERROR) return reject(2, status);
    auto release = qScopeGuard([&] { FreeMibTable(fresh); });
    if (attempt && expired()) break;
    if (!updateInterfaceMetrics(AF_UNSPEC)) return reject(3);
    const bool bulkIpv4 = m_exclusionRoutes.size() > 256 &&
                          m_routeHandle && m_routeHandle != INVALID_HANDLE_VALUE;
    // Every deletion must also be absent from the unfiltered owner snapshot.
    // This includes short lists and monitors without notification registration.
    if (!m_batchDeleted.isEmpty()) {
      for (ULONG i = 0; i < fresh->NumEntries; ++i) {
        const auto& row = fresh->Table[i];
        const auto& dest = row.DestinationPrefix;
        if (dest.Prefix.si_family != AF_INET && dest.Prefix.si_family != AF_INET6) continue;
        const auto it = m_batchDeleted.constFind(IPAddress(prefixToAddress(&dest), dest.PrefixLength));
        if (it != m_batchDeleted.cend() && sameExclusionKey(row, it.value())) return reject(4);
      }
    }
    if (bulkIpv4 && !verifyIpv4Snapshot(fresh)) return reject(4);
    keepPhysicalRows(fresh, m_luid);
    for (auto* data : std::as_const(m_exclusionRoutes)) {
      if (attempt && expired()) return reject(9);
      if (!updateExclusionRoute(data, fresh, true, bulkIpv4)) return reject(5);
    }
    for (const auto& row : std::as_const(m_batchDeleted)) {
      if (attempt && expired()) return reject(9);
      DWORD receipt;
      if (!isRouteAbsent(row, &receipt)) return reject(6, receipt);
    }
    if (attempt && expired()) break;
    if (!updateCapturedRoutes(AF_UNSPEC, fresh, attempt != 0)) return reject(7);
    if (attempt && expired()) break;
    if (bulkIpv4 && !confirmIpv4Exclusions()) return reject(8);
    if (attempt && expired()) break;
    if (pending != m_pendingRouteChanges.load(std::memory_order_acquire)) continue;
    // On contention require a quiet interval for tagged changes as well.
    if (attempt && tagged != m_exclusionChanges.load(std::memory_order_acquire)) continue;
    return true;
  }
  return reject(9);
}

bool WindowsRouteMonitor::addExclusionRoute(const IPAddress& prefix) {
  if (!m_batchTable) logger.debug() << "Adding exclusion route for" << prefix.toString();

  // Silently ignore non-routeable addresses.
  QHostAddress addr = prefix.address();
  if (addr.protocol() == QAbstractSocket::UnknownNetworkLayerProtocol ||
      addr.isLoopback() || addr.isBroadcast() || addr.isLinkLocal() ||
      addr.isMulticast()) {
    return true;
  }

  // The caller stops forward writes on failure, but an undo must still try
  // every remaining row. Keep the phase failure sticky across later successes.
  // A phase has one direction. Do not overwrite an unsettled delete.
  if (m_batchDeleted.contains(prefix)) {
    m_batchFailed = true;
    return false;
  }
  if (m_exclusionRoutes.contains(prefix)) {
    if (m_batchTable) {
      const bool ok = updateExclusionRoute(m_exclusionRoutes.value(prefix), m_batchTable);
      if (!ok) m_batchFailed = true;
      else m_retiring.remove(prefix);
      return ok;
    }
    PMIB_IPFORWARD_TABLE2 table;
    const int family = prefix.type() == QAbstractSocket::IPv6Protocol ? AF_INET6 : AF_INET;
    if (GetIpForwardTable2(family, &table) != NO_ERROR) return false;
    if (!updateInterfaceMetrics(family)) { FreeMibTable(table); return false; }
    const bool retiring = m_retiring.remove(prefix);
    const bool captured = updateCapturedRoutes(family, table);
    const bool routed = updateExclusionRoute(m_exclusionRoutes.value(prefix), table);
    FreeMibTable(table);
    if (retiring && !(captured && routed)) m_retiring.insert(prefix);
    return captured && routed;
  }

  // Allocate and initialize the MIB routing table row.
  MIB_IPFORWARD_ROW2* data = new MIB_IPFORWARD_ROW2;
  InitializeIpForwardEntry(data);
  if (prefix.address().protocol() == QAbstractSocket::IPv6Protocol) {
    Q_IPV6ADDR buf = prefix.address().toIPv6Address();

    memcpy(&data->DestinationPrefix.Prefix.Ipv6.sin6_addr, &buf, sizeof(buf));
    data->DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
    data->DestinationPrefix.PrefixLength = prefix.prefixLength();
  } else {
    quint32 buf = prefix.address().toIPv4Address();

    data->DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(buf);
    data->DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    data->DestinationPrefix.PrefixLength = prefix.prefixLength();
  }
  data->NextHop.si_family = data->DestinationPrefix.Prefix.si_family;

  // Set the rest of the flags for a static route.
  data->ValidLifetime = 0xffffffff;
  data->PreferredLifetime = 0xffffffff;
  data->Metric = EXCLUSION_ROUTE_METRIC;
  data->Protocol = MIB_IPPROTO_NETMGMT;
  data->Loopback = false;
  data->AutoconfigureAddress = false;
  data->Publish = false;
  data->Immortal = false;
  data->Age = 0;

  if (m_batchTable) {
    m_exclusionRoutes[prefix] = data;
    const bool ok = updateExclusionRoute(data, m_batchTable);
    if (!ok) m_batchFailed = true;
    return ok;
  }

  PMIB_IPFORWARD_TABLE2 table;
  int family;
  if (prefix.address().protocol() == QAbstractSocket::IPv6Protocol) {
    family = AF_INET6;
  } else {
    family = AF_INET;
  }

  DWORD result = GetIpForwardTable2(family, &table);
  if (result != NO_ERROR) {
    logger.error() << "Failed to fetch routing table:" << result;
    delete data;
    return false;
  }
  if (!updateInterfaceMetrics(family)) {
    FreeMibTable(table);
    delete data;
    return false;
  }
  m_exclusionRoutes[prefix] = data;
  const bool captured = updateCapturedRoutes(family, table);
  const bool routed = updateExclusionRoute(data, table);
  FreeMibTable(table);

  return captured && routed;
}

bool WindowsRouteMonitor::deleteExclusionRoute(const IPAddress& prefix) {
  if (!m_batchTable) logger.debug() << "Deleting exclusion route for" << prefix.address().toString();

  if (prefix.address().protocol() == QAbstractSocket::UnknownNetworkLayerProtocol) {
    return true;
  }

  MIB_IPFORWARD_ROW2* data = m_exclusionRoutes.value(prefix);
  if (data == nullptr) {
    if (m_batchTable) return true;
    return updateCapturedRoutes(prefix.type() == QAbstractSocket::IPv6Protocol ? AF_INET6 : AF_INET);
  }

  m_retiring.insert(prefix);
  DeleteStage stage = DeleteStage::PreRead;
  const DWORD result = deleteExclusion(data, &stage);
  if (!isSuccessfulRouteDelete(result)) {
    logger.error() << "Failed to delete route to"
                   << prefix.toString()
                   << "result:" << result;
    if (m_batchTable) m_batchFailed = true;
    return false;
  }
  // A successful delete return is not an absence receipt. Keep ownership when
  // the row is still present or the readback is otherwise ambiguous so a
  // later cleanup/retry cannot discard a possibly installed route.
  if (data->InterfaceLuid.Value != 0 && !isRouteAbsent(*data)) {
    logger.error() << "Route delete was not confirmed for"
                   << prefix.toString();
    if (m_batchTable) m_batchFailed = true;
    return false;
  }
  // A standalone caller has no subsequent phase receipt.
  if (!m_batchTable && data->InterfaceLuid.Value &&
      checkMissingExclusion(*data, NO_ERROR) != NO_ERROR) return false;
  m_retiring.remove(prefix);
  m_exclusionRoutes.remove(prefix);

  if (m_batchTable) {
    if (data->InterfaceLuid.Value) m_batchDeleted.insert(prefix, *data);
    delete data;
    return true;
  }

  // Captured routes might have changed.
  const bool captured = updateCapturedRoutes(data->DestinationPrefix.Prefix.si_family);

  delete data;
  return captured;
}

QSet<IPAddress> WindowsRouteMonitor::deleteExclusionRoutesOnShutdown(
    const QList<IPAddress>& routes) {
  if (QThread::currentThread() != thread() || m_batchTable) return {};
  if (m_defaultRouteCapture || !m_clonedRoutes.isEmpty()) {
    QSet<IPAddress> confirmed;
    for (const auto& route : routes) {
      if (deleteExclusionRoute(route)) confirmed.insert(route);
    }
    return confirmed;
  }

  // Only validated IPv4 hosts may enter workers. Process other installed
  // keys on the owner before the same final snapshot, not after it.
  QList<IPAddress> keys, serial, uninstalled;
  QSet<IPAddress> seen;
  ADDRESS_FAMILY family = AF_INET;
  for (const auto& prefix : routes) {
    if (seen.contains(prefix)) return {};
    seen.insert(prefix);
    const auto* row = m_exclusionRoutes.value(prefix);
    if (!row || !row->InterfaceLuid.Value) {
      uninstalled.append(prefix);
      continue;
    }
    const auto& dest = row->DestinationPrefix;
    if ((dest.Prefix.si_family != AF_INET && dest.Prefix.si_family != AF_INET6) ||
        dest.PrefixLength != prefix.prefixLength() ||
        prefixToAddress(&dest) != prefix.address() ||
        row->Protocol != MIB_IPPROTO_NETMGMT || row->Metric != EXCLUSION_ROUTE_METRIC) return {};
    if (dest.Prefix.si_family == AF_INET6) family = AF_UNSPEC;
    if (dest.Prefix.si_family != AF_INET || dest.PrefixLength != 32 ||
        (row->NextHop.si_family == AF_UNSPEC && row->NextHop.Ipv4.sin_addr.s_addr == 0)) {
      serial.append(prefix);
      continue;
    }
    if (row->NextHop.si_family != AF_INET) return {};
    keys.append(prefix);
  }
  const auto hostCount = keys.size();
  keys.append(serial);
  std::vector<MIB_IPFORWARD_ROW2> copies;
  copies.reserve(keys.size());
  QHash<IPAddress, qsizetype> index;
  for (const auto& prefix : std::as_const(keys)) {
    index.insert(prefix, copies.size());
    copies.push_back(*m_exclusionRoutes.value(prefix));
  }

  // The caller participates. No QObject or shared Qt container on workers.
  struct Receipt {
    DeleteStage stage = DeleteStage::PreRead;
    DWORD status = NO_ERROR;
    void confirm(const MIB_IPFORWARD_ROW2& row) {
      if (isRouteAbsent(row, &status)) stage = DeleteStage::Confirmed;
      else stage = status == NO_ERROR ? DeleteStage::Returned : DeleteStage::PostRead;
    }
  };
  std::vector<Receipt> receipts(copies.size());
  const MIB_IPFORWARD_ROW2* rows = copies.data();
  auto* results = receipts.data();
  shutdown14::Plan plan{m_pendingRouteChanges, m_exclusionChanges};
  plan.slots14.resize(copies.size());
  try {
    plan.prepare(m_routeHandle && m_routeHandle != INVALID_HANDLE_VALUE &&
                 !m_batchFailed && m_batchDeleted.isEmpty() && m_retiring.isEmpty() &&
                 !m_routeChangeTimer.isActive(), m_luid, rows, hostCount, index);
  } catch (...) {
    plan.flags |= 128;
  }
  const auto remove = [rows, results, &plan](size_t i) {
    auto& result = results[i];
    result.status = plan.remove(i, rows[i], result.stage);
  };
  const auto confirm = [rows, results](size_t i) {
    auto& result = results[i];
    if (isSuccessfulRouteDelete(result.status)) result.confirm(rows[i]);
  };
  size_t processed = 0;
  if (hostCount > 256 && m_routeHandle && m_routeHandle != INVALID_HANDLE_VALUE) {
    // Keep the ownership read adjacent to Delete. Verify each eligible key
    // against the smaller table only after all host deletions have finished.
    std::atomic_size_t nextDelete{0}, nextRead{0};
    QSemaphore deleted, readReady;
    const auto drain = [count = size_t(hostCount)](auto& next, auto op) {
      for (;;) {
        const auto i = next.fetch_add(1, std::memory_order_relaxed);
        if (i >= count) break;
        op(i);
      }
    };
    QThreadPool pool;
    pool.setMaxThreadCount(3);
    int workers = 0;
    for (int i = 0; i < 3; ++i) {
      if (pool.tryStart([&] {
            drain(nextDelete, remove);
            deleted.release();
            readReady.acquire();
            drain(nextRead, confirm);
          })) ++workers;
    }
    drain(nextDelete, remove);
    if (workers) {
      deleted.acquire(workers);
      readReady.release(workers);
    }
    drain(nextRead, confirm);
    if (!pool.waitForDone()) {
      for (const auto& prefix : std::as_const(keys)) m_retiring.insert(prefix);
      return {};
    }
    processed = size_t(hostCount);
  }
  for (; processed < copies.size(); ++processed) {
    remove(processed);
    confirm(processed);
  }

  // Neither a native delete nor repeated point misses alone are sufficient.
  if (!copies.empty()) {
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    DWORD status = GetIpForwardTable2(family, &table);
    if (family == AF_INET && status == ERROR_NOT_SUPPORTED) {
      for (size_t i = 0; i < copies.size(); ++i)
        if (results[i].stage == DeleteStage::Confirmed) results[i].confirm(rows[i]);
      status = GetIpForwardTable2(AF_UNSPEC, &table);
    }
    if (status == NO_ERROR && table) {
      for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& row = table->Table[i];
        const auto& dest = row.DestinationPrefix;
        if (dest.Prefix.si_family != AF_INET && dest.Prefix.si_family != AF_INET6) continue;
        const auto it = index.constFind(IPAddress(prefixToAddress(&dest), dest.PrefixLength));
        if (it == index.cend()) continue;
        auto& result = results[it.value()];
        if (result.stage == DeleteStage::Confirmed && sameExclusionKey(row, rows[it.value()]))
          result = {DeleteStage::Snapshot, NO_ERROR};
      }
      FreeMibTable(table);
    } else {
      for (auto& result : receipts)
        if (result.stage == DeleteStage::Confirmed) result = {DeleteStage::Snapshot, status};
    }
  }

  QSet<IPAddress> confirmed;
  confirmed.reserve(routes.size());
  QHash<DeleteStage, int> failures;
  DWORD firstStatus = NO_ERROR;
  for (qsizetype i = 0; i < keys.size(); ++i) {
    const auto& result = results[i];
    if (result.stage != DeleteStage::Confirmed) {
      if (failures.isEmpty()) firstStatus = result.status;
      ++failures[result.stage];
      m_retiring.insert(keys.at(i));
      continue;
    }
    m_retiring.remove(keys.at(i));
    delete m_exclusionRoutes.take(keys.at(i));
    confirmed.insert(keys.at(i));
  }
  for (const auto& prefix : std::as_const(uninstalled)) {
    if (deleteExclusionRoute(prefix)) confirmed.insert(prefix);
  }
  if (!failures.isEmpty()) {
    logger.error() << "Shutdown exclusion failures preRead" << failures.value(DeleteStage::PreRead)
                   << "ownership" << failures.value(DeleteStage::Ownership)
                   << "delete" << failures.value(DeleteStage::Delete)
                   << "postRead" << failures.value(DeleteStage::PostRead)
                   << "returned" << failures.value(DeleteStage::Returned)
                   << "snapshot" << failures.value(DeleteStage::Snapshot)
                   << "status" << firstStatus;
  }
  logger.debug() << "Shutdown exclusions requested" << routes.size()
                 << "confirmed" << confirmed.size();
  return confirmed;
}

bool WindowsRouteMonitor::flushRouteTable(
    QHash<IPAddress, MIB_IPFORWARD_ROW2*>& table) {
  bool cleaned = true;
  for (auto i = table.begin(); i != table.end();) {
    MIB_IPFORWARD_ROW2* data = i.value();
    if (&table == &m_exclusionRoutes) m_retiring.insert(i.key());
    const DWORD result = &table == &m_exclusionRoutes
                             ? deleteExclusion(data)
                             : (data->InterfaceLuid.Value ? DeleteIpForwardEntry2(data) : NO_ERROR);
    if (!isSuccessfulRouteDelete(result) ||
        (data->InterfaceLuid.Value != 0 && !isRouteAbsent(*data))) {
      logger.error() << "Failed to delete route to"
                     << i.key().toString()
                     << "result:" << result;
      cleaned = false;
      ++i;
      continue;
    }
    delete data;
    if (&table == &m_exclusionRoutes) m_retiring.remove(i.key());
    i = table.erase(i);
  }
  return cleaned;
}

bool WindowsRouteMonitor::setDetaultRouteCapture(bool enable) {
  m_defaultRouteCapture = enable;

  // Flush any captured routes when disabling the feature.
  if (!m_defaultRouteCapture) {
    return flushRouteTable(m_clonedRoutes);
  }
  return true;
}

void WindowsRouteMonitor::routeChanged() {
  if (!m_routeChangeTimer.isActive()) {
    m_routeChangeTimer.start();
  }
}

void WindowsRouteMonitor::notifyRouteChanged() {
  m_pendingRouteChanges.fetch_add(1, std::memory_order_relaxed);
  bool expected = false;
  if (m_routeChangeQueued.compare_exchange_strong(
          expected, true, std::memory_order_acq_rel)) {
    QMetaObject::invokeMethod(this, "routeChanged", Qt::QueuedConnection);
  }
}

void WindowsRouteMonitor::processRouteChanges() {
  if (m_batchTable) {
    m_routeChangeTimer.start();
    return;
  }
  // Only consume events covered by the next snapshot. A change racing
  // with the read must still schedule another reconciliation below.
  const int routeChangeCount =
      m_pendingRouteChanges.exchange(0, std::memory_order_acq_rel);
  PMIB_IPFORWARD_TABLE2 table;
  DWORD result = GetIpForwardTable2(AF_UNSPEC, &table);
  if (result != NO_ERROR) {
    logger.error() << "Failed to fetch routing table:" << result;
    if (!m_routeChangeTimer.isActive()) {
      m_routeChangeTimer.start();
    }
    return;
  }

  logger.debug() << "Routes changed, processing" << routeChangeCount
                 << "coalesced notifications";

  bool updated = updateInterfaceMetrics(AF_UNSPEC);
  if (updated) {
    keepPhysicalRows(table, m_luid);
    updated = updateCapturedRoutes(AF_UNSPEC, table) && updated;
    for (auto i = m_exclusionRoutes.cbegin(); i != m_exclusionRoutes.cend(); ++i) {
      if (m_retiring.contains(i.key())) continue;
      updated = updateExclusionRoute(i.value(), table) && updated;
    }
  }

  FreeMibTable(table);

  m_routeChangeQueued.store(false, std::memory_order_release);
  if (!updated && !m_routeChangeTimer.isActive()) {
    m_routeChangeTimer.start();
  }
  if (m_pendingRouteChanges.load(std::memory_order_acquire) > 0) {
    bool expected = false;
    if (m_routeChangeQueued.compare_exchange_strong(
            expected, true, std::memory_order_acq_rel)) {
      QMetaObject::invokeMethod(this, "routeChanged", Qt::QueuedConnection);
    }
  }
}
