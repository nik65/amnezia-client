/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef WINDOWSROUTEMONITOR_H
#define WINDOWSROUTEMONITOR_H

#include <WS2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <winsock2.h>
#include <ws2ipdef.h>

#include <atomic>

#include <QHash>
#include <QDeadlineTimer>
#include <QStringList>
#include <QList>
#include <QMap>
#include <QObject>
#include <QSet>
#include <QTimer>

#include "ipaddress.h"

class WindowsRouteMonitor final : public QObject {
  Q_OBJECT

 public:
  WindowsRouteMonitor(quint64 luid, QObject* parent);
  ~WindowsRouteMonitor();

  bool setDetaultRouteCapture(bool enable);

  // Synchronous, non-nestable phase on the monitor thread. Always finish a
  // successful begin, even after an error, before starting the caller's rollback.
  bool beginExclusionBatch();
  struct ReadbackBudget {
    ReadbackBudget(const QStringList& before, const QStringList& after);
    QDeadlineTimer request;
    qint64 phaseMs;
  };
  bool finishExclusionBatch(const ReadbackBudget* budget = nullptr);
  bool addExclusionRoute(const IPAddress& prefix);
  bool deleteExclusionRoute(const IPAddress& prefix);
  QSet<IPAddress> deleteExclusionRoutesOnShutdown(const QList<IPAddress>& routes);
  bool flushExclusionRoutes() { return flushRouteTable(m_exclusionRoutes); };

  quint64 getLuid() const { return m_luid; }
  void notifyRouteChanged();
  void noteExclusionChange() { m_exclusionChanges.fetch_add(1, std::memory_order_release); }

 public slots:
  void routeChanged();

 private:
  bool isRouteExcluded(const IP_ADDRESS_PREFIX* dest) const;
  static bool routeContainsDest(const IP_ADDRESS_PREFIX* route,
                                const IP_ADDRESS_PREFIX* dest);
  static QHostAddress prefixToAddress(const IP_ADDRESS_PREFIX* dest);

  bool flushRouteTable(QHash<IPAddress, MIB_IPFORWARD_ROW2*>& table);
  bool createExclusion(MIB_IPFORWARD_ROW2* data);
  bool updateExclusionRoute(MIB_IPFORWARD_ROW2* data, void* table,
                            bool verifyOnly = false, bool ipv4Verified = false);
  bool verifyIpv4Snapshot(const MIB_IPFORWARD_TABLE2* table) const;
  bool confirmIpv4Exclusions() const;
  bool updateInterfaceMetrics(int family);
  bool updateCapturedRoutes(int family);
  bool updateCapturedRoutes(int family, void* table, bool verifyOnly = false);
  void processRouteChanges();

  PMIB_IPFORWARD_TABLE2 m_batchTable = nullptr;
  QHash<IPAddress, MIB_IPFORWARD_ROW2> m_batchDeleted;
  // Keep exact descriptors for cleanup, without treating them as desired routes.
  QSet<IPAddress> m_retiring;
  bool m_batchFailed = false;
  QHash<IPAddress, MIB_IPFORWARD_ROW2*> m_exclusionRoutes;
  QMap<quint64, ULONG> m_interfaceMetricsIpv4;
  QMap<quint64, ULONG> m_interfaceMetricsIpv6;

  // Default route cloning
  bool m_defaultRouteCapture = false;
  QHash<IPAddress, MIB_IPFORWARD_ROW2*> m_clonedRoutes;

  const quint64 m_luid = 0;
  HANDLE m_routeHandle = INVALID_HANDLE_VALUE;
  QTimer m_routeChangeTimer;
  std::atomic_bool m_routeChangeQueued = false;
  std::atomic_int m_pendingRouteChanges = 0;
  std::atomic<quint64> m_exclusionChanges = 0;
};

#endif /* WINDOWSROUTEMONITOR_H */
