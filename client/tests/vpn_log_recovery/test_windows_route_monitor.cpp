// Run the production WindowsRouteMonitor with an in-memory IP Helper API.
// Every route write and callback registration is replaced before inclusion.
#include <QtTest>
#include "daemon/exclusionpolicytransaction.h"
#include "platforms/windows/daemon/windowsroutemonitor.h"

#include <QMutex>
#include <QThread>
namespace RouteApi {
int mode = -1, sourceCalls = 0, bestCalls = 0;
QMutex routeLock;
int simulateReturn = -1;
QSet<Qt::HANDLE> threadIds;
Qt::HANDLE snapshotThread = nullptr;
int deleteCalls = 0, firstAbsentAfter = 0;
enum class ShutdownFault { None, RefuseDelete, Keep, Readback, Hidden, DenyLookup };
Qt::HANDLE subnetThread = nullptr;
int subnetReadPhase = -1;
ShutdownFault shutdownFault = ShutdownFault::None;
bool faultDeleted = false;
DWORD firstLookup = NO_ERROR;
DWORD snapshotError = NO_ERROR;
int faultReads = 0;
bool faultKey(const MIB_IPFORWARD_ROW2& row) {
    return row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr == htonl(0x0a1f0007);
}
QList<MIB_IPFORWARD_ROW2> rows;
int tableReads = 0, metricReads = 0, receipts = 0;
PIPFORWARD_CHANGE_CALLBACK callback = nullptr;
PVOID context = nullptr;
enum class Race { None, LoseAfterPhysical, LoseDuringFinal, LateOwn, BusyOwn, RestoreAfterDelete, PhysicalEvent, NoSnapshot };
Race race = Race::None;
MIB_IPFORWARD_ROW2 restoreAtFinalRead = {};
bool noRegistration = false;
bool includeIpv6 = false;
WindowsRouteMonitor* notifyOnRead = nullptr;
int delayedEvents = 0, createCalls = 0;
bool switchGateway = false;
bool loseClone = false;
int slowRead = 0;
QElapsedTimer burst;
int burstMs = 0;
WindowsRouteMonitor* changeGatewayAfterSnapshot = nullptr;
quint64 physicalLuid = 2;
DWORD createFailure = NO_ERROR, deleteFailure = NO_ERROR;
DWORD interfaceFailure = NO_ERROR;
bool loseCreatedRow = false, retainDeletedRow = false;
bool same(const MIB_IPFORWARD_ROW2& a, const MIB_IPFORWARD_ROW2& b) {
    return a.InterfaceLuid.Value == b.InterfaceLuid.Value &&
           a.DestinationPrefix.PrefixLength == b.DestinationPrefix.PrefixLength &&
           memcmp(&a.DestinationPrefix.Prefix, &b.DestinationPrefix.Prefix, sizeof(SOCKADDR_INET)) == 0;
}
DWORD create(const MIB_IPFORWARD_ROW2* row) {
    ++createCalls;
    if (createFailure != NO_ERROR) return createFailure;
    for (const auto& existing : rows) if (same(*row, existing)) return ERROR_OBJECT_ALREADY_EXISTS;
    if (!loseCreatedRow) rows.append(*row);
    return NO_ERROR;
}
DWORD remove(const MIB_IPFORWARD_ROW2* row) {
    QMutexLocker lock(&routeLock);
    ++deleteCalls;
    if (row->DestinationPrefix.PrefixLength == 24) {
        subnetThread = QThread::currentThreadId();
        subnetReadPhase = tableReads;
    }
    if (faultKey(*row)) {
        if (shutdownFault == ShutdownFault::RefuseDelete) return ERROR_ACCESS_DENIED;
        if (shutdownFault == ShutdownFault::Keep) return NO_ERROR;
        if (shutdownFault == ShutdownFault::Readback) faultDeleted = true;
    }
    if (deleteFailure != NO_ERROR) return deleteFailure;
    for (int i = 0; i < rows.size(); ++i) {
        if (same(*row, rows[i])) {
            if (simulateReturn >= 0 && faultKey(*row)) {
                auto r = rows.takeAt(i);
                rows.append(r);
                shutdownFault = ShutdownFault::Hidden;
                return DWORD(simulateReturn);
            }
            if (!retainDeletedRow) rows.removeAt(i);
            return NO_ERROR;
        }
    }
    return ERROR_NOT_FOUND;
}
DWORD get(MIB_IPFORWARD_ROW2* row) {
    QMutexLocker lock(&routeLock);
    threadIds.insert(QThread::currentThreadId());
    if (faultDeleted && faultKey(*row)) return ERROR_ACCESS_DENIED;
    ++receipts;
    if (mode == 18 && bestCalls == 1) return ERROR_ACCESS_DENIED;
    if (faultKey(*row) && ++faultReads == 1 && firstLookup != NO_ERROR) {
        row->InterfaceLuid.Value = 0;  // Failed calls cannot be used as fresh keys.
        return firstLookup;
    }
    if (shutdownFault == ShutdownFault::Hidden && faultKey(*row)) return ERROR_NOT_FOUND;
    if (shutdownFault == ShutdownFault::DenyLookup && faultKey(*row)) return ERROR_ACCESS_DENIED;
    if (notifyOnRead) {
        notifyOnRead->notifyRouteChanged();
        notifyOnRead = nullptr;
    }
    for (const auto& existing : rows) {
        if (same(*row, existing)) { *row = existing; return NO_ERROR; }
    }
    if (firstAbsentAfter < 0) firstAbsentAfter = deleteCalls;
    return ERROR_NOT_FOUND;
}
DWORD table(ADDRESS_FAMILY family, PMIB_IPFORWARD_TABLE2* result) {
    snapshotThread = QThread::currentThreadId();
    if (family == AF_INET && snapshotError != NO_ERROR) return snapshotError;
    if (family == AF_INET && race == Race::NoSnapshot) return ERROR_NOT_SUPPORTED;
    if (family == AF_INET && race == Race::RestoreAfterDelete) {
        rows.append(restoreAtFinalRead);
        race = Race::None;
    }
    ++tableReads;
    if (slowRead < 0 && tableReads==3) {
        QThread::msleep(-slowRead);
        slowRead = 0;
    }
    if (mode >= 0) for (auto& r : rows) r.InterfaceIndex = 17;
    *result = static_cast<PMIB_IPFORWARD_TABLE2>(calloc(1, sizeof(MIB_IPFORWARD_TABLE2) + rows.size() * sizeof(MIB_IPFORWARD_ROW2)));
    for (const auto& row : std::as_const(rows)) {
        if (family == AF_UNSPEC || family == row.DestinationPrefix.Prefix.si_family)
            (*result)->Table[(*result)->NumEntries++] = row;
    }
    if (family == AF_UNSPEC && (delayedEvents > 0 ||
            (burstMs && burst.elapsed() < burstMs))) {
        if (delayedEvents > 0) --delayedEvents;
        if (slowRead > 0) {
            QThread::msleep(slowRead);
            slowRead = 0;
        }
        if (loseClone) {
            rows.removeLast();
            loseClone = false;
        }
        if (switchGateway)
            rows.first().NextHop.Ipv4.sin_addr.s_addr = htonl(0xc0a80102);
        auto row = rows.first();
        callback(context, &row, MibParameterNotification);
    }
    if (race == Race::LoseAfterPhysical && family == AF_UNSPEC) {
        rows.removeLast(); // No callback yet. The later IPv4 read must still reject.
        race = Race::None;
    }
    if (family == AF_INET && race != Race::None) {
        auto row = rows.last();
        if (race == Race::LoseDuringFinal) rows.removeLast();
        if (race == Race::PhysicalEvent) row = rows.first();
        callback(context, &row, race == Race::LoseDuringFinal ? MibDeleteInstance : MibParameterNotification);
        if (race != Race::BusyOwn) race = Race::None;
    }
    if (changeGatewayAfterSnapshot) {
        rows.first().NextHop.Ipv4.sin_addr.s_addr = htonl(0xc0a80102);
        changeGatewayAfterSnapshot->notifyRouteChanged();
        changeGatewayAfterSnapshot = nullptr;
    }
    return NO_ERROR;
}
DWORD interfaces(ADDRESS_FAMILY, PMIB_IPINTERFACE_TABLE* result) {
    ++metricReads;
    if (interfaceFailure != NO_ERROR) return interfaceFailure;
    *result = static_cast<PMIB_IPINTERFACE_TABLE>(calloc(1, sizeof(MIB_IPINTERFACE_TABLE) + sizeof(MIB_IPINTERFACE_ROW)));
    (*result)->NumEntries = 1;
    auto& row = (*result)->Table[0];
    row.Family = AF_INET; row.InterfaceLuid.Value = physicalLuid; row.Connected = true; row.Metric = 10;
    if (includeIpv6) {
        (*result)->NumEntries = 2;
        (*result)->Table[1] = row;
        (*result)->Table[1].Family = AF_INET6;
    }
    return NO_ERROR;
}
DWORD notify(ADDRESS_FAMILY, PIPFORWARD_CHANGE_CALLBACK cb, PVOID ctx, BOOLEAN, HANDLE* result) {
    if (noRegistration) return ERROR_NOT_SUPPORTED;
    callback = cb;
    context = ctx;
    *result = reinterpret_cast<HANDLE>(1); return NO_ERROR;
}
DWORD cancel(HANDLE) { return NO_ERROR; }
void release(PVOID allocation) { free(allocation); }
void reset() {
    shutdownFault = ShutdownFault::None;
    deleteCalls = firstAbsentAfter = 0;
    subnetThread = nullptr;
    subnetReadPhase = -1;
    faultDeleted = false;
    firstLookup = snapshotError = NO_ERROR;
    faultReads = 0;
    threadIds.clear();
    snapshotThread = nullptr;
    tableReads = metricReads = receipts = 0;
    delayedEvents = createCalls = 0;
    switchGateway = false;
    loseClone = false;
    burstMs = slowRead = 0;
    race = Race::None;
    noRegistration = false;
    includeIpv6 = false;
    context = nullptr;
    callback = nullptr;
    notifyOnRead = changeGatewayAfterSnapshot = nullptr;
    physicalLuid = 2;
    rows.clear(); createFailure = deleteFailure = NO_ERROR; loseCreatedRow = false;
    retainDeletedRow = false;
    interfaceFailure = NO_ERROR;
    MIB_IPFORWARD_ROW2 route = {};
    route.InterfaceLuid.Value = 2;
    route.DestinationPrefix.Prefix.si_family = AF_INET;
    route.NextHop.si_family = AF_INET;
    route.NextHop.Ipv4.sin_addr.s_addr = htonl(0xc0a80101);
    route.Metric = 3; route.Protocol = MIB_IPPROTO_NETMGMT;
    rows.append(route);
}

MIB_IPFORWARD_ROW2 capturedSourceRoute() {
    MIB_IPFORWARD_ROW2 route = rows.first();
    route.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(0x0a1f0001);
    route.DestinationPrefix.PrefixLength = 32;
    return route;
}

int countRoute(quint64 luid, quint32 address) {
    int count = 0;
    for (const auto& row : rows) {
        if (row.InterfaceLuid.Value == luid &&
            row.DestinationPrefix.Prefix.si_family == AF_INET &&
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr == htonl(address) &&
            row.DestinationPrefix.PrefixLength == 32) {
            ++count;
        }
    }
    return count;
}
}

// Legacy cases deliberately exercise the stock path on an unsupported source API.
namespace RouteApi {
DWORD sourceTable(ADDRESS_FAMILY family, PMIB_UNICASTIPADDRESS_TABLE* out) {
    if (mode < 0) return ERROR_NOT_SUPPORTED;
    if (family != AF_INET) std::abort();
    ++sourceCalls;
    if (mode == 11) return ERROR_ACCESS_DENIED;
    *out = static_cast<PMIB_UNICASTIPADDRESS_TABLE>(calloc(1, sizeof(MIB_UNICASTIPADDRESS_TABLE)));
    (*out)->NumEntries = 1;
    auto& item = (*out)->Table[0];
    item.Address.Ipv4.sin_family = AF_INET;
    item.Address.Ipv4.sin_addr.s_addr = htonl(0xc0a80102);
    item.InterfaceLuid.Value = 2;
    item.InterfaceIndex = 17;
    item.DadState = IpDadStatePreferred;
    item.SkipAsSource = mode == 12;
    if (mode == 13 && sourceCalls == 2) item.Address.Ipv4.sin_addr.s_addr++;
    if (mode == 14 && sourceCalls == 2) rows.first().Metric++;
    if (mode == 15 && sourceCalls == 2) rows.last().Metric++;
    if (mode == 16 && sourceCalls == 2) rows.append(rows.last());
    return NO_ERROR;
}
DWORD bestRoute(const NET_LUID* luid, NET_IFINDEX index, const SOCKADDR_INET* local,
                const SOCKADDR_INET* dst, ULONG flags, PMIB_IPFORWARD_ROW2 result, SOCKADDR_INET* source) {
    QMutexLocker lock(&routeLock);
    if (mode < 0 || !luid || index || local || !dst || flags || dst->si_family != AF_INET) std::abort();
    const int call = ++bestCalls;
    for (auto& row : rows) {
        if (row.InterfaceLuid.Value != luid->Value || row.DestinationPrefix.PrefixLength != 32 ||
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr != dst->Ipv4.sin_addr.s_addr) continue;
        *result = row;
        source->Ipv4.sin_family = AF_INET;
        source->Ipv4.sin_addr.s_addr = htonl(0xc0a80102);
        if (call == 1) {
            if (mode == 2) callback(context, nullptr, MibDeleteInstance);
            if (mode == 3) callback(context, &row, MibDeleteInstance);
            if (mode == 4) return ERROR_ACCESS_DENIED;
            if (mode == 5) result->Metric++;
            if (mode == 17) return ERROR_NOT_FOUND;
        }
        if (call == 33) {
            if (mode == 6) callback(context, nullptr, MibDeleteInstance);
            if (mode == 7) callback(context, &row, MibDeleteInstance);
            if (mode == 8) return ERROR_ACCESS_DENIED;
            if (mode == 9) result->Metric = ++row.Metric;
            if (mode == 10) result->NextHop.Ipv4.sin_addr.s_addr++;
            if (mode == 19) source->Ipv4.sin_addr.s_addr++;
            if (mode == 20) result->DestinationPrefix.PrefixLength = 24;
            if (mode == 21) return ERROR_FILE_NOT_FOUND;
            if (mode == 22) return ERROR_NOT_FOUND;
            if (mode == 23) return ERROR_INVALID_PARAMETER;
            if (mode == 24) result->Protocol = MIB_IPPROTO_LOCAL;
            if (mode == 25) result->InterfaceIndex++;
            if (mode == 26) result->InterfaceLuid.Value++;
            if (mode == 27) callback(context, nullptr, MibParameterNotification);
        }
        return NO_ERROR;
    }
    return ERROR_NOT_FOUND;
}
}
#define GetBestRoute2 RouteApi::bestRoute
#define GetUnicastIpAddressTable RouteApi::sourceTable

#define InitializeIpForwardEntry(row) (*(row) = MIB_IPFORWARD_ROW2{})
#define CreateIpForwardEntry2 RouteApi::create
#define DeleteIpForwardEntry2 RouteApi::remove
#define GetIpForwardEntry2 RouteApi::get
#define GetIpForwardTable2 RouteApi::table
#define GetIpInterfaceTable RouteApi::interfaces
#define NotifyRouteChange2 RouteApi::notify
#define CancelMibChangeNotify2 RouteApi::cancel
#define FreeMibTable RouteApi::release
#include "platforms/windows/daemon/windowsroutemonitor.cpp"

class WindowsRouteMonitorTests : public QObject {
    Q_OBJECT
private slots:
    void init() { RouteApi::reset(); }
    void shutdownSample_data() {
        QTest::addColumn<int>("scenario");
        for (int i = 0; i <= 31; ++i) QTest::newRow(qPrintable(QString::number(i))) << i;
    }
    void shutdownSample() {
        using namespace RouteApi;
        QFETCH(int, scenario);
        WindowsRouteMonitor monitor(9, nullptr);
        QList<IPAddress> keys;
        QVERIFY(monitor.beginExclusionBatch());
        for (int i = 1; i <= 257; ++i) {
            keys.append(IPAddress(QHostAddress(0x0a1f0000u + i)));
            QVERIFY(monitor.addExclusionRoute(keys.last()));
        }
        QVERIFY(monitor.finishExclusionBatch());
        QVERIFY(monitor.setDetaultRouteCapture(false));
        mode = scenario;
        bestCalls = sourceCalls = deleteCalls = receipts = 0;
        const int before = tableReads;
        if (mode == 1) callback(context, nullptr, MibDeleteInstance);
        if (mode == 28) shutdownFault = ShutdownFault::Readback;
        if (mode == 29) shutdownFault = ShutdownFault::Keep;
        if (mode == 30) monitor.routeChanged();
        if (mode == 31) simulateReturn = ERROR_NOT_FOUND;
        auto done = monitor.deleteExclusionRoutesOnShutdown(keys);
        mode = -1;
        simulateReturn = -1;
        const bool held = QList<int>{4,5,8,9,15,16,18,23,24}.contains(scenario);
        const int count = scenario == 11 ? 0 : 257 - int(held);
        QCOMPARE(deleteCalls, count);
        QCOMPARE(done.size(), count - int(scenario == 28 || scenario == 29 || scenario == 31));
        if (held) QCOMPARE(rows.size(), scenario == 16 ? 3 : 2);
        const bool skip = scenario == 11 || scenario == 12 || scenario == 30;
        const bool fallback = (scenario >= 2 && scenario <= 5) || (scenario >= 13 && scenario <= 18);
        QCOMPARE(sourceCalls, scenario == 30 ? 0 : skip ? 1 : 2);
        QCOMPARE(bestCalls, skip ? 0 : fallback ? 32 : 289);
        QCOMPARE(tableReads - before, 1 + (scenario == 12 ? 1 : skip ? 0 : 2));
        if (scenario <= 1) QCOMPARE(receipts, 257 + 32);
        if (QList<int>{6,7,10,19,20,21,22,25,26,27}.contains(scenario))
            QVERIFY(receipts >= 257 + 32 + 1);
        if (scenario == 2 || scenario == 3 || scenario == 13 || scenario == 14 || scenario == 17)
            QCOMPARE(receipts, 2 * 257 + 32);
    }
    void earlyMissingGroup() {
        using namespace RouteApi;
        WindowsRouteMonitor monitor(9,nullptr);
        QList<IPAddress> keys;
        QVERIFY(monitor.beginExclusionBatch());
        for(int i=0;i<257;++i){
            keys.append(IPAddress(QHostAddress(0x0a1f0010u+i)));
            QVERIFY(monitor.addExclusionRoute(keys.last()));
        }
        QVERIFY(monitor.finishExclusionBatch());
        rows.resize(1);
        const int reads = tableReads;
        receipts = deleteCalls = 0;
        QVERIFY(monitor.beginExclusionBatch());
        for(const auto& key:keys) QVERIFY(monitor.deleteExclusionRoute(key));
        QVERIFY(monitor.finishExclusionBatch());
        qInfo()<<"early absent"<<keys.size()<<"tables"<<tableReads-reads<<"point"<<receipts<<"deleted"<<deleteCalls;
        QCOMPARE(deleteCalls,0);
        QCOMPARE(tableReads-reads,2);
    }
    void directCleanupCost() {
        using namespace RouteApi;
        WindowsRouteMonitor monitor(9,nullptr);
        QList<IPAddress> keys;
        QVERIFY(monitor.beginExclusionBatch());
        for(int i=0;i<256;++i){
            keys.append(IPAddress(QHostAddress(0x0a1f0010u+i)));
            QVERIFY(monitor.addExclusionRoute(keys.last()));
        }
        QVERIFY(monitor.finishExclusionBatch());
        const int reads = tableReads;
        receipts = deleteCalls = 0;
        for(const auto& key:keys) QVERIFY(monitor.deleteExclusionRoute(key));
        qInfo()<<"direct cleanup"<<keys.size()<<"tables"<<tableReads-reads<<"point"<<receipts<<"deleted"<<deleteCalls;
        QCOMPARE(tableReads-reads,256);
        QCOMPARE(deleteCalls,256);
        QCOMPARE(rows.size(),1);
    }

    void returnedHidden_data() {
        QTest::addColumn<int>("retained");
        QTest::newRow("two")<<2;
        QTest::newRow("many")<<257;
        QTest::newRow("no-registration")<<258;
    }
    void returnedHidden() {
        using namespace RouteApi;
        QFETCH(int, retained);
        noRegistration = retained == 258;
        WindowsRouteMonitor monitor(9, nullptr);
        const IPAddress target(QHostAddress(0x0a1f0007u));
        QVERIFY(monitor.beginExclusionBatch());
        for(int i=0;i<retained;++i) QVERIFY(monitor.addExclusionRoute(IPAddress(QHostAddress(0x0a1f0010u+i))));
        QVERIFY(monitor.addExclusionRoute(target));
        QVERIFY(monitor.finishExclusionBatch());
        auto original=rows.last();
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.deleteExclusionRoute(target));
        QCOMPARE(countRoute(physicalLuid,0x0a1f0007u),0);
        rows.append(original);
        shutdownFault=ShutdownFault::Hidden;
        const int before=tableReads;
        const bool finished=monitor.finishExclusionBatch();
        shutdownFault=ShutdownFault::None;
        QVERIFY(tableReads>before);
        const bool cleaned=monitor.deleteExclusionRoute(target);
        qInfo()<<"finish"<<finished<<"cleanup"<<cleaned<<"left"<<countRoute(physicalLuid,0x0a1f0007u);
        QVERIFY(!finished);
        QVERIFY(cleaned);
        QCOMPARE(countRoute(physicalLuid,0x0a1f0007u),0);
    }
    void changedAfterRead_data(){
      QTest::addColumn<int>("count");QTest::addColumn<int>("status");QTest::addColumn<bool>("noSnapshot");
      for(int n:{1,257})for(int status:{0,1168})for(bool fallback:{false,true})
        QTest::newRow(qPrintable(QString("%1/%2/%3").arg(n).arg(status).arg(fallback)))<<n<<status<<fallback;
    }
    void changedAfterRead(){
      using namespace RouteApi;
      QFETCH(int,count);QFETCH(int,status);QFETCH(bool,noSnapshot);
      WindowsRouteMonitor monitor(9,nullptr);
      QList<IPAddress> keys;
      QVERIFY(monitor.beginExclusionBatch());
      for(int i=0;i<count;++i){keys.append(IPAddress(QHostAddress(0x0a1f0007u+i)));QVERIFY(monitor.addExclusionRoute(keys.last()));}
      QVERIFY(monitor.finishExclusionBatch());
      if(noSnapshot)race=Race::NoSnapshot;
      simulateReturn=status;
      const auto result=monitor.deleteExclusionRoutesOnShutdown(keys);
      shutdownFault=ShutdownFault::None;simulateReturn=-1;race=Race::None;
      QCOMPARE(rows.size(),2);
      qInfo()<<"status"<<status<<"ack"<<result.contains(keys.first())<<"left"<<countRoute(physicalLuid,0x0a1f0007u);
      QVERIFY(!result.contains(keys.first()));
      QVERIFY(monitor.deleteExclusionRoute(keys.first()));
      QCOMPARE(rows.size(),1);
    }
    void hiddenCleanup_data() {
        QTest::addColumn<int>("count");
        QTest::addColumn<int>("mode");
        for (int count : {1, 257}) {
            const QByteArray type = count == 1 ? "serial-" : "bulk-";
            for (int mode = 0; mode <= 5; ++mode)
                QTest::newRow((type + QByteArray::number(mode)).constData()) << count << mode;
        }
    }
    void hiddenCleanup() {
        using namespace RouteApi;
        QFETCH(int, count);
        QFETCH(int, mode);
        WindowsRouteMonitor monitor(9, nullptr);
        QList<IPAddress> keys;
        if (mode == 2 || mode == 3) {
            rows.first().NextHop = {};
            if (mode == 2) rows.first().NextHop.si_family = AF_INET;
        }
        QVERIFY(monitor.beginExclusionBatch());
        for (int i = 0; i < count; ++i) {
            keys.append(IPAddress(QHostAddress(0x0a1f0007u + i)));
            QVERIFY(monitor.addExclusionRoute(keys.last()));
        }
        QVERIFY(monitor.finishExclusionBatch());
        QVERIFY(faultKey(rows.at(1)));
        const auto original = rows.at(1);
        if (mode == 2 || mode == 3) rows[1].NextHop.si_family = mode == 2 ? AF_UNSPEC : AF_INET;
        if (mode == 1) ++rows[1].Metric;
        if (mode == 4) snapshotError = ERROR_ACCESS_DENIED;
        if (mode == 5) snapshotError = ERROR_NOT_FOUND;
        shutdownFault = ShutdownFault::Hidden;
        const auto done = monitor.deleteExclusionRoutesOnShutdown(keys);
        QCOMPARE(done.size(), mode >= 4 ? 0 : count - 1);
        QVERIFY(!done.contains(keys.first()));
        QCOMPARE(deleteCalls, count - 1);
        QCOMPARE(rows.size(), 2);
        shutdownFault = ShutdownFault::None;
        snapshotError = NO_ERROR;
        if (mode == 1) {
            QVERIFY(!monitor.deleteExclusionRoute(keys.first()));
            QCOMPARE(deleteCalls, count - 1);
            QCOMPARE(rows.at(1).Metric, original.Metric + 1);
        }
        rows[1] = original;
        if (mode >= 4) QCOMPARE(monitor.deleteExclusionRoutesOnShutdown(keys).size(), count);
        else QVERIFY(monitor.deleteExclusionRoute(keys.first()));
        QCOMPARE(deleteCalls, count);
        QCOMPARE(rows.size(), 1);
    }

    void trackedCreateCollisionRetainsCleanup_data() {
        QTest::addColumn<bool>("restoring");
        QTest::newRow("cleanup") << false;
        QTest::newRow("explicit-restore") << true;
    }
    void trackedCreateCollisionRetainsCleanup() {
        using namespace RouteApi;
        QFETCH(bool, restoring);
        WindowsRouteMonitor monitor(9, nullptr);
        const IPAddress target(QHostAddress(0x0a1f0007u));
        QVERIFY(monitor.addExclusionRoute(target));
        const auto original = rows.last();
        shutdownFault = ShutdownFault::Hidden;
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.deleteExclusionRoute(target)); // provisional, rejected by finish
        QVERIFY(!monitor.finishExclusionBatch());
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(!monitor.addExclusionRoute(target));
        QVERIFY(!monitor.finishExclusionBatch());
        QCOMPARE(deleteCalls, 0);
        QCOMPARE(rows.size(), 2);
        shutdownFault = ShutdownFault::None;
        ++rows.last().Metric;
        QVERIFY(!monitor.deleteExclusionRoute(target));
        QCOMPARE(deleteCalls, 0);
        rows.last() = original;
        if (restoring) {
            QVERIFY(monitor.beginExclusionBatch());
            QVERIFY(monitor.addExclusionRoute(target));
            QVERIFY(monitor.finishExclusionBatch());
            QCOMPARE(rows.size(), 2);
        }
        QVERIFY(monitor.deleteExclusionRoute(target));
        QCOMPARE(deleteCalls, 1);
        QCOMPARE(rows.size(), 1);
    }

    void hiddenNewRowCannotBeForgotten() {
        using namespace RouteApi;
        WindowsRouteMonitor monitor(9, nullptr);
        const IPAddress target(QHostAddress(0x0a1f0007u));
        shutdownFault = ShutdownFault::Hidden;
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(!monitor.addExclusionRoute(target));
        QCOMPARE(faultReads, 2);
        QVERIFY(!monitor.finishExclusionBatch());
        QVERIFY(!monitor.deleteExclusionRoute(target));
        QCOMPARE(rows.size(), 2);
        QCOMPARE(deleteCalls, 0);
        shutdownFault = ShutdownFault::None;
        QVERIFY(monitor.deleteExclusionRoute(target));
        QCOMPARE(deleteCalls, 1);
        QCOMPARE(rows.size(), 1);
    }

    void shutdownReadbackDoesNotRestore_data() {
        QTest::addColumn<int>("count");
        QTest::newRow("single") << 1;
        QTest::newRow("bulk") << 257;
    }
    void shutdownReadbackDoesNotRestore() {
        using namespace RouteApi;
        QFETCH(int, count);
        WindowsRouteMonitor monitor(9, nullptr);
        QList<IPAddress> keys;
        QVERIFY(monitor.beginExclusionBatch());
        for (int i = 0; i < count; ++i) {
            keys.append(IPAddress(QHostAddress(0x0a1f0007u + i)));
            QVERIFY(monitor.addExclusionRoute(keys.last()));
        }
        QVERIFY(monitor.finishExclusionBatch());
        QVERIFY(monitor.setDetaultRouteCapture(false));
        QVERIFY(faultKey(rows.at(1)));
        shutdownFault = ShutdownFault::Readback;
        const auto done = monitor.deleteExclusionRoutesOnShutdown(keys);
        QCOMPARE(done.size(), count - 1);
        QVERIFY(!done.contains(keys.first()));
        QVERIFY(faultDeleted);
        QCOMPARE(rows.size(), 1); // The OS removed it, but the readback failed.

        shutdownFault = ShutdownFault::None;
        faultDeleted = false;
        const auto before = tableReads;
        auto physical = rows.first();
        QVERIFY(callback && context);
        callback(context, &physical, MibParameterNotification);
        QTRY_VERIFY_WITH_TIMEOUT(tableReads > before, 2000);
        const int recreated = countRoute(physicalLuid, 0x0a1f0007u);
        const auto retry = monitor.deleteExclusionRoutesOnShutdown({keys.first()});
        QCOMPARE(retry.size(), 1);
        QVERIFY(retry.contains(keys.first()));
        QCOMPARE(rows.size(), 1);
        QCOMPARE(recreated, 0);
    }
    void returnedBatchKey_data() {
        QTest::addColumn<int>("retained");
        QTest::addColumn<int>("action");
        for (int count : {2, 257}) {
            const QByteArray tag = count == 2 ? "small-" : "bulk-";
            QTest::newRow((tag + "foreign").constData()) << count << 0;
            QTest::newRow((tag + "owned").constData()) << count << 1;
            QTest::newRow((tag + "explicit-rollback").constData()) << count << 2;
        }
    }
    void returnedBatchKey() {
        using namespace RouteApi;
        QFETCH(int, retained);
        QFETCH(int, action);
        WindowsRouteMonitor monitor(9, nullptr);
        const IPAddress target(QHostAddress(0x0a1f0007u));
        QVERIFY(monitor.beginExclusionBatch());
        for (int i = 0; i < retained; ++i)
            QVERIFY(monitor.addExclusionRoute(IPAddress(QHostAddress(0x0a1f0010u + i))));
        QVERIFY(monitor.addExclusionRoute(target));
        QVERIFY(monitor.finishExclusionBatch());
        const auto original = rows.last();
        QVERIFY(faultKey(original));
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.deleteExclusionRoute(target));
        QCOMPARE(countRoute(physicalLuid, 0x0a1f0007u), 0);
        // The small path checks absence directly. The bulk path also takes
        // a final IPv4 snapshot, after the point read has confirmed absence.
        if (retained > 256) {
            restoreAtFinalRead = original;
            race = Race::RestoreAfterDelete;
        } else {
            rows.append(original);
        }
        QVERIFY(!monitor.finishExclusionBatch());
        QCOMPARE(countRoute(physicalLuid, 0x0a1f0007u), 1);
        QVERIFY(faultKey(rows.last()));

        if (action == 0) {
            ++rows.last().Metric;
            const int prior = deleteCalls;
            const bool claimed = monitor.deleteExclusionRoute(target);
            QCOMPARE(deleteCalls, prior);
            QCOMPARE(countRoute(physicalLuid, 0x0a1f0007u), 1);
            QCOMPARE(rows.last().Metric, original.Metric + 1);
            QVERIFY(!claimed);
            rows.last() = original;
        } else if (action == 2) {
            // Only explicit rollback can make this an active route again.
            QVERIFY(monitor.beginExclusionBatch());
            QVERIFY(monitor.addExclusionRoute(target));
            QVERIFY(monitor.finishExclusionBatch());
            QCOMPARE(countRoute(physicalLuid, 0x0a1f0007u), 1);
        }
        const int prior = deleteCalls;
        QVERIFY(monitor.deleteExclusionRoute(target));
        QCOMPARE(countRoute(physicalLuid, 0x0a1f0007u), 0);
        QCOMPARE(deleteCalls, prior + 1);
        QCOMPARE(rows.size(), retained + 1);
    }

    void failedFinishDoesNotReactivateDeletedKey() {
        using namespace RouteApi;
        WindowsRouteMonitor monitor(9, nullptr);
        const IPAddress target(QHostAddress(0x0a1f0007u));
        QVERIFY(monitor.addExclusionRoute(target));
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.deleteExclusionRoute(target));
        interfaceFailure = ERROR_ACCESS_DENIED;
        QVERIFY(!monitor.finishExclusionBatch());
        interfaceFailure = NO_ERROR;
        const int before = tableReads;
        auto physical = rows.first();
        QVERIFY(callback && context);
        callback(context, &physical, MibParameterNotification);
        QTRY_VERIFY_WITH_TIMEOUT(tableReads > before, 2000);
        QCOMPARE(rows.size(), 1);
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(!monitor.finishExclusionBatch()); // unresolved until explicit action
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.addExclusionRoute(target));
        QVERIFY(monitor.finishExclusionBatch());
        QCOMPARE(rows.size(), 2);
        QVERIFY(monitor.deleteExclusionRoute(target));
    }
    void limitedExclusionRead_data() {
        QTest::addColumn<int>("code");
        QTest::addColumn<bool>("adding");
        for (bool adding : {false, true}) {
            const QByteArray prefix = adding ? "create-" : "delete-";
            for (int code : {2, 1168, 5, 87})
                QTest::newRow((prefix + QByteArray::number(code)).constData()) << code << adding;
        }
    }
    void limitedExclusionRead() {
        using namespace RouteApi;
        QFETCH(int, code);
        QFETCH(bool, adding);
        const IPAddress target(QHostAddress(0x0a1f0007u));
        WindowsRouteMonitor monitor(9, nullptr);
        if (!adding) QVERIFY(monitor.addExclusionRoute(target));
        QVERIFY(monitor.beginExclusionBatch());
        faultReads = 0;
        firstLookup = DWORD(code);
        const bool transient = code == ERROR_NOT_FOUND || code == ERROR_FILE_NOT_FOUND;
        const bool result = adding ? monitor.addExclusionRoute(target) : monitor.deleteExclusionRoute(target);
        QCOMPARE(result, transient);
        QCOMPARE(faultReads, transient ? (adding ? 2 : 3) : 1);
        QCOMPARE(deleteCalls, int(!adding && transient));
        QCOMPARE(monitor.finishExclusionBatch(), transient);
        QCOMPARE(countRoute(physicalLuid, 0x0a1f0007u), int(adding || !transient));
    }
    void repeatedMissOrForeignRetryNeverAuthorizesDelete() {
        using namespace RouteApi;
        WindowsRouteMonitor monitor(9, nullptr);
        const IPAddress target(QHostAddress(0x0a1f0007u));
        shutdownFault = ShutdownFault::Hidden;
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(!monitor.addExclusionRoute(target));
        QCOMPARE(faultReads, 2);
        QVERIFY(!monitor.finishExclusionBatch());
        shutdownFault = ShutdownFault::None;
        faultReads = 0;
        firstLookup = ERROR_NOT_FOUND;
        ++rows.last().Metric;
        QVERIFY(!monitor.deleteExclusionRoute(target));
        QCOMPARE(faultReads, 2);
        QCOMPARE(deleteCalls, 0);
        QCOMPARE(rows.size(), 2);
        --rows.last().Metric;
        QVERIFY(monitor.deleteExclusionRoute(target));
        QCOMPARE(rows.size(), 1);
    }
    void shutdownNextHop_data() {
        QTest::addColumn<int>("mode");
        QTest::newRow("gateway") << 0;
        QTest::newRow("one-unspecified") << 1;
        QTest::newRow("foreign-unspecified") << 2;
    }
    void shutdownNextHop() {
        using namespace RouteApi;
        QFETCH(int, mode);
        if (mode) {
            auto local = rows.first();
            local.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(0x0a22a000);
            local.DestinationPrefix.PrefixLength = 24;
            local.NextHop = {};
            rows.append(local);
        }
        const int physical = rows.size();
        WindowsRouteMonitor monitor(9, nullptr);
        QList<IPAddress> keys{IPAddress(QStringLiteral("10.34.160.2"))};
        for (int i = 1; i <= 1261; ++i)
            keys.append(IPAddress(QHostAddress(0x0a1f0000u + i)));
        QVERIFY(monitor.setDetaultRouteCapture(true));
        QVERIFY(monitor.beginExclusionBatch());
        for (const auto& key : std::as_const(keys)) QVERIFY(monitor.addExclusionRoute(key));
        QVERIFY(monitor.finishExclusionBatch());
        QVERIFY(monitor.setDetaultRouteCapture(false));
        QCOMPARE(rows.size(), physical + 1262);
        const auto original = rows.at(physical);
        QCOMPARE(int(original.NextHop.si_family), mode ? AF_UNSPEC : AF_INET);
        QCOMPARE(ntohl(rows.last().NextHop.Ipv4.sin_addr.s_addr), 0xc0a80101u);
        const bool foreign = mode == 2;
        if (foreign) rows[physical].Metric++;
        const int reads = tableReads;
        deleteCalls = receipts = 0;
        const auto done = monitor.deleteExclusionRoutesOnShutdown(keys);
        QCOMPARE(done.size(), 1262 - int(foreign));
        QCOMPARE(done.contains(keys.first()), !foreign);
        QCOMPARE(deleteCalls, 1262 - int(foreign));
        QCOMPARE(receipts, 2524 - int(foreign));
        QCOMPARE(tableReads, reads + 1);
        QCOMPARE(rows.size(), physical + int(foreign));
        if (foreign) {
            QCOMPARE(rows.last().Metric, original.Metric + 1);
            rows.last() = original;
            QVERIFY(monitor.deleteExclusionRoute(keys.first()));
            QCOMPARE(rows.size(), physical);
        }
    }
    void mixedShutdownKeepsHostBatch() {
        using namespace RouteApi;
        WindowsRouteMonitor monitor(9, nullptr);
        QList<IPAddress> keys;
        keys.append(IPAddress(QStringLiteral("10.44.0.0/24")));
        for (int i = 1; i <= 257; ++i)
            keys.append(IPAddress(QHostAddress(0x0a1f0000u + i)));
        QVERIFY(monitor.beginExclusionBatch());
        for (const auto& key : std::as_const(keys)) QVERIFY(monitor.addExclusionRoute(key));
        QVERIFY(monitor.finishExclusionBatch());
        QVERIFY(monitor.setDetaultRouteCapture(false));
        const int lastRead = tableReads;
        deleteCalls = receipts = 0;
        const auto done = monitor.deleteExclusionRoutesOnShutdown(keys);
        QCOMPARE(done.size(), 258);
        QCOMPARE(deleteCalls, 258);
        QCOMPARE(receipts, 516);
        QCOMPARE(rows.size(), 1);
        QCOMPARE(tableReads, lastRead + 1);
        QCOMPARE(subnetThread, QThread::currentThreadId());
        QCOMPARE(subnetReadPhase, lastRead); // owner subnet deletion precedes shared receipt
    }
    void shutdownReadOrder_data() {
        QTest::addColumn<int>("count");
        QTest::addColumn<bool>("registered");
        QTest::newRow("small") << 256 << true;
        QTest::newRow("no-callback") << 257 << false;
        QTest::newRow("large") << 257 << true;
        QTest::newRow("first-feed") << 1263 << true;
        QTest::newRow("second-feed") << 3541 << true;
    }
    void shutdownReadOrder() {
        using namespace RouteApi;
        QFETCH(int, count);
        QFETCH(bool, registered);
        noRegistration = !registered;
        WindowsRouteMonitor monitor(9, nullptr);
        QList<IPAddress> keys;
        QVERIFY(monitor.beginExclusionBatch());
        for (int i = 1; i <= count; ++i) {
            keys.append(IPAddress(QHostAddress(0x0a1f0000u + i)));
            QVERIFY(monitor.addExclusionRoute(keys.last()));
        }
        QVERIFY(monitor.finishExclusionBatch());
        QVERIFY(monitor.setDetaultRouteCapture(false));
        receipts = deleteCalls = 0;
        const int tables = tableReads;
        firstAbsentAfter = -1;
        const auto confirmed = monitor.deleteExclusionRoutesOnShutdown(keys);
        QCOMPARE(confirmed.size(), count);
        QCOMPARE(rows.size(), 1);
        QCOMPARE(deleteCalls, count);
        QCOMPARE(receipts, 2 * count);
        QCOMPARE(tableReads, tables + 1);
        QCOMPARE(firstAbsentAfter, registered && count > 256 ? count : 1);
    }
    void shutdownReceipts_data() {
        QTest::addColumn<int>("fault");
        QTest::newRow("3540") << 0;
        QTest::newRow("foreign-marker") << 1;
        QTest::newRow("delete-denied") << 2;
        QTest::newRow("false-success") << 3;
        QTest::newRow("readback-denied") << 4;
        QTest::newRow("returns-at-owner-snapshot") << 5;
        QTest::newRow("owner-fallback") << 6;
        QTest::newRow("unchanged-small") << 7;
        QTest::newRow("hidden-until-owner-read") << 8;
        QTest::newRow("pre-read-denied") << 9;
        QTest::newRow("already-absent-confirmed") << 10;
        QTest::newRow("single-pre-read-miss") << 11;
        QTest::newRow("miss-and-reappearing-key") << 12;
    }
    void shutdownReceipts() {
        using namespace RouteApi;
        QFETCH(int, fault);
        WindowsRouteMonitor monitor(9, nullptr);
        const int count = fault == 0 ? 3540 : (fault == 7 ? 256 : 257);
        QList<IPAddress> keys;
        QVERIFY(monitor.beginExclusionBatch());
        for (int i = 1; i <= count; ++i) {
            keys.append(IPAddress(QHostAddress(0x0a1f0000u + i)));
            QVERIFY(monitor.addExclusionRoute(keys.last()));
        }
        QVERIFY(monitor.deleteExclusionRoutesOnShutdown(keys).isEmpty());
        QCOMPARE(rows.size(), count + 1);
        QVERIFY(monitor.finishExclusionBatch());
        QVERIFY(monitor.setDetaultRouteCapture(false));
        QVERIFY(faultKey(rows.at(7)));
        const auto original = rows.at(7);
        if (fault == 1) rows[7].Metric++;
        if (fault == 2) shutdownFault = ShutdownFault::RefuseDelete;
        if (fault == 3) shutdownFault = ShutdownFault::Keep;
        if (fault == 4) shutdownFault = ShutdownFault::Readback;
        if (fault == 5) {
            restoreAtFinalRead = original;
            restoreAtFinalRead.Metric++;
            race = Race::RestoreAfterDelete;
        }
        if (fault == 6) race = Race::NoSnapshot;
        if (fault == 8) shutdownFault = ShutdownFault::Hidden;
        if (fault == 9) shutdownFault = ShutdownFault::DenyLookup;
        if (fault == 10) rows.removeAt(7);
        if (fault == 11 || fault == 12) firstLookup = ERROR_NOT_FOUND;
        if (fault == 12) {
            restoreAtFinalRead = original;
            race = Race::RestoreAfterDelete;
        }
        receipts = deleteCalls = faultReads = 0;
        threadIds.clear();
        snapshotThread = nullptr;
        const auto confirmed = monitor.deleteExclusionRoutesOnShutdown(keys);
        const bool failed = (fault >= 1 && fault <= 5) || fault == 8 || fault == 9 || fault == 12;
        QCOMPARE(confirmed.size(), count - int(failed));
        QCOMPARE(confirmed.contains(keys.at(6)), !failed);
        QCOMPARE(deleteCalls, count - int(fault == 1 || (fault >= 8 && fault <= 10)));
        if (fault == 8) QCOMPARE(faultReads, 3); // two misses, absence read, snapshot veto
        if (fault == 9 || fault == 1) QCOMPARE(faultReads, 1);
        if (fault == 11 || fault == 12) QCOMPARE(faultReads, 3);
        QVERIFY(threadIds.size() >= 1 && threadIds.size() <= 4);
        if (fault == 7) {
            QCOMPARE(threadIds.size(), 1);
        }
        QCOMPARE(snapshotThread, QThread::currentThreadId());
        if (!fault || fault == 6) {
            QCOMPARE(receipts, count * (fault == 6 ? 3 : 2));
            qInfo() << "shutdown rows" << count << "threads" << threadIds.size()
                    << "receipts" << receipts << "deletes" << deleteCalls;
        }
        if (failed) {
            if (fault != 4) {
                QCOMPARE(rows.size(), 2);
                QVERIFY(faultKey(rows.at(1)));
                rows[1] = original;
            }
            shutdownFault = ShutdownFault::None;
            faultDeleted = false;
            const int before = receipts;
            QVERIFY(monitor.deleteExclusionRoute(keys.at(6)));
            QCOMPARE(receipts - before, fault == 4 ? 3 : 2);
        }
        QCOMPARE(rows.size(), 1);
    }
    void readbackClassification() {
        using Budget = WindowsRouteMonitor::ReadbackBudget;
        QStringList left, right;
        for (int j=0;j<128;++j) {
            left << QString::number(j);
            right << QString::number(j+128);
        }
        QCOMPARE(Budget(left,right).phaseMs,250);
        left << QStringLiteral("300");
        QCOMPARE(Budget(left,right).phaseMs,2000);
        left += right;
        QCOMPARE(Budget(left,left).phaseMs,2000);
        QCOMPARE(Budget(left,{}).phaseMs,2000);
        QCOMPARE(Budget({},left).phaseMs,2000);
        QCOMPARE(Budget(right,right).phaseMs,250);
    }
    void readbackClone_data() {
        QTest::addColumn<bool>("lost");
        QTest::newRow("stable") << false;
        QTest::newRow("missing") << true;
    }
    void readbackClone() {
        using namespace RouteApi;
        WindowsRouteMonitor monitor(9, nullptr);
        rows.append(capturedSourceRoute());
        QVERIFY(monitor.setDetaultRouteCapture(true));
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.finishExclusionBatch());
        QVERIFY(monitor.beginExclusionBatch());
        QFETCH(bool, lost);
        QCOMPARE(rows.last().InterfaceLuid.Value,9);
        loseClone=lost;
        delayedEvents=1;
        const int oldWrites = createCalls+deleteCalls;
        QCOMPARE(monitor.finishExclusionBatch(),!lost);
        QCOMPARE(createCalls+deleteCalls,oldWrites);
        QCOMPARE(countRoute(9,0x0a1f0001),int(!lost));
    }
    void readbackBurst_data() {
        QTest::addColumn<int>("count");
        QTest::addColumn<int>("scenario");
        QTest::newRow("small-40ms") << 3 << 0;
        QTest::newRow("large-40ms") << 3540 << 0;
        QTest::newRow("large-slow-first") << 3540 << 1;
        QTest::newRow("expired-request") << 3 << 2;
        QTest::newRow("large-continuous") << 3540 << 3;
        QTest::newRow("retry-crosses-phase-limit") << 3 << 4;
        QTest::newRow("steady-large") << 3540 << 5;
    }
    void readbackBurst() {
        using namespace RouteApi;
        QFETCH(int,count);
        QFETCH(int,scenario);
        WindowsRouteMonitor monitor(9,nullptr);
        QStringList routes;
        for (int i=0; i<count; ++i) routes << QHostAddress(0x0a1f0001u+i*2).toString();
        WindowsRouteMonitor::ReadbackBudget budget({},routes);
        QVERIFY(monitor.beginExclusionBatch());
        for (const auto& ip:routes) QVERIFY(monitor.addExclusionRoute(IPAddress(ip)));
        if (scenario==1) { slowRead=550; delayedEvents=1; }
        if (scenario==2) { budget.request=QDeadlineTimer(0); delayedEvents=1; }
        if (scenario==4) { slowRead=-280; delayedEvents=1; }
        if (scenario==0 || scenario==3) {
            burstMs=scenario==0 ? 40 : 10000;
            burst.start();
        }
        QElapsedTimer clock;
        clock.start();
        const bool ok=monitor.finishExclusionBatch(&budget);
        qInfo()<<"window"<<count<<clock.elapsed()<<"ms, reads"<<tableReads<<"result"<<ok;
        burstMs=0;
        QCOMPARE(ok,scenario<2 || scenario==5);
        QCOMPARE(createCalls,count);
        QCOMPARE(deleteCalls,0);
        if (scenario==2) QCOMPARE(tableReads,2);
        if (scenario==4) QCOMPARE(tableReads,3);
        if (scenario==5) QCOMPARE(tableReads,3);
        QVERIFY(tableReads<=13);
    }
    void finishEpoch_data() {
        QTest::addColumn<int>("scenario");
        QTest::newRow("delayed-apply") << 0;
        QTest::newRow("delayed-undo") << 1;
        QTest::newRow("gateway-changed") << 2;
        QTest::newRow("sustained-churn") << 3;
        QTest::newRow("delayed-both-phases") << 4;
    }
    void finishEpoch() {
        using namespace amnezia::exclusionPolicy;
        using namespace RouteApi;
        QFETCH(int, scenario);
        QStringList before, after;
        for (quint32 i=0; i<1262; ++i) {
            after.append(QHostAddress(0x0a1f0001u + i*2).toString());
            if (i<2) before.append(after.last());
        }
        WindowsRouteMonitor monitor(9, nullptr);
        const auto add = [&](const QString& ip) { return monitor.addExclusionRoute(IPAddress(ip)); };
        const auto remove = [&](const QString& ip) { return monitor.deleteExclusionRoute(IPAddress(ip)); };
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(add(QStringLiteral("10.32.0.1")));
        for (const auto& ip : before) QVERIFY(add(ip));
        QVERIFY(monitor.finishExclusionBatch());
        int phase = 0;
        bool repeatedWrite = false;
        const auto batch = [&](auto write) {
            if (!monitor.beginExclusionBatch() || !write()) return false;
            ++phase;
            if (scenario==3) delayedEvents=1000;
            else if (scenario==2 && phase==1) { switchGateway=true; delayedEvents=1; }
            else if (scenario==4 || (scenario==1 ? phase==2 : phase==1)) delayedEvents=2;
            const int writes = createCalls+deleteCalls;
            const bool ok = monitor.finishExclusionBatch();
            repeatedWrite |= writes!=createCalls+deleteCalls;
            delayedEvents=0;
            return ok;
        };
        QList<int> permits;
        const auto firewall = [&](const QStringList& addresses) {
            permits.append(int(addresses.size()));
            return !(addresses.size()==1262 && (scenario==1 || scenario==4));
        };
        const auto result=replace(before,after,firewall,add,remove,batch);
        qInfo() << "readback" << int(result) << "phases" << phase << "tables" << tableReads
                << "created" << createCalls << "deleted" << deleteCalls << "permits" << permits;
        QVERIFY(!repeatedWrite);
        QCOMPARE(createCalls,1263);
        QVERIFY(tableReads<=40);
        if (scenario==0) {
            QCOMPARE(result,Updated);
            QCOMPARE(phase,1);
            QCOMPARE(permits,QList<int>({2,1262}));
            QCOMPARE(deleteCalls,0);
        } else {
            QCOMPARE(phase,2);
            QCOMPARE(deleteCalls,1260);
            if (scenario==1 || scenario==4) {
                QCOMPARE(result,RolledBack);
                QCOMPARE(permits,QList<int>({2,1262,2,2}));
            } else {
                QCOMPARE(result,Uncertain);
                QCOMPARE(permits,QList<int>({2,2}));
            }
        }
        QCOMPARE(rows.size(),scenario==0 ? 1264 : 4);
    }
    void fullDnsDelta_data() {
        QTest::addColumn<bool>("killSwitch");
        QTest::newRow("routes-only") << false;
        QTest::newRow("with-firewall") << true;
    }
    void fullDnsDelta() {
        using namespace amnezia::exclusionPolicy;
        QFETCH(bool, killSwitch);
        QStringList before, after;
        for (quint32 i = 0; i < 1262 + 2280; ++i) {
            const auto ip = QHostAddress(0x0a1f0001u + i * 2).toString();
            if (i < 1262) before.append(ip);
            if (i >= 2) after.append(ip);
        }
        const QString endpoint = QStringLiteral("10.32.0.1");
        {
            WindowsRouteMonitor monitor(9, nullptr);
            const auto add = [&](const QString& ip) { return monitor.addExclusionRoute(IPAddress(ip)); };
            const auto remove = [&](const QString& ip) { return monitor.deleteExclusionRoute(IPAddress(ip)); };
            const auto batch = [&](auto write) {
                if (!monitor.beginExclusionBatch()) return false;
                const bool written = write();
                return monitor.finishExclusionBatch() && written;
            };
            QVERIFY(batch([&] {
                if (!add(endpoint)) return false;
                for (const auto& ip : before) if (!add(ip)) return false;
                return true;
            }));
            QList<qsizetype> permits;
            const auto firewall = [&](const QStringList& routes) {
                permits.append(routes.size());
                return true;
            };
            const int baseReads = RouteApi::receipts;
            const int baseTables = RouteApi::tableReads;
            const auto result = killSwitch ? replace(before, after, firewall, add, remove, batch)
                                           : replaceRoutes(before, after, add, remove, batch);
            QCOMPARE(result, Updated);
            qInfo() << "delta-1262-3540" << killSwitch
                    << "pointReads" << RouteApi::receipts - baseReads
                    << "snapshotReads" << RouteApi::tableReads - baseTables;
            QCOMPARE(permits, killSwitch ? QList<qsizetype>({1260, 3540}) : QList<qsizetype>());
            QCOMPARE(RouteApi::tableReads, 9);  // Three phases, three snapshots per phase.
            QCOMPARE(RouteApi::receipts - baseReads, 2280 + 2 * 3);
            QCOMPARE(RouteApi::metricReads, 6);
            QCOMPARE(RouteApi::rows.size(), 3542);  // Default, endpoint and 3540 exclusions.
            QSet<QString> remaining(after.begin(), after.end());
            remaining.insert(endpoint);
            for (const auto& row : std::as_const(RouteApi::rows)) {
                if (row.DestinationPrefix.PrefixLength == 0) continue;
                QCOMPARE(row.DestinationPrefix.PrefixLength, 32);
                QCOMPARE(row.InterfaceLuid.Value, 2);
                QVERIFY(remaining.remove(QHostAddress(ipv4PrefixAddress(row.DestinationPrefix)).toString()));
            }
            QVERIFY(remaining.isEmpty());
        }
        QCOMPARE(RouteApi::rows.size(), 1);
    }
    void largeBatchUsesBoundedSnapshots() {
        WindowsRouteMonitor monitor(9, nullptr);
        QVERIFY(monitor.setDetaultRouteCapture(true));
        QVERIFY(monitor.beginExclusionBatch());
        for (quint32 i = 1; i <= 257; ++i)
            QVERIFY(monitor.addExclusionRoute(IPAddress(QHostAddress(0x0a1f0000u + i))));
        QVERIFY(monitor.finishExclusionBatch());
        QCOMPARE(RouteApi::rows.size(), 258);
        QCOMPARE(RouteApi::tableReads, 3);
        QCOMPARE(RouteApi::metricReads, 2);
        QCOMPARE(RouteApi::receipts, 257);  // Creation readback for every row.
        QVERIFY(monitor.beginExclusionBatch());
        for (quint32 i = 1; i <= 257; ++i)
            QVERIFY(monitor.deleteExclusionRoute(IPAddress(QHostAddress(0x0a1f0000u + i))));
        QVERIFY(monitor.finishExclusionBatch());
        QCOMPARE(RouteApi::rows.size(), 1);
        QCOMPARE(RouteApi::tableReads, 5);
        QCOMPARE(RouteApi::metricReads, 4);
        QCOMPARE(RouteApi::receipts, 1028);
    }
    void snapshotMismatchRejects_data() {
        QTest::addColumn<int>("fault");
        const char* cases[] = {"missing", "duplicate", "gateway", "metric", "protocol",
                               "prefix", "length", "luid", "next-hop", "physical-event",
                               "lost-after-physical", "tagged-delete-after-copy",
                               "wrong-family", "wrong-hop-family", "duplicate-other-luid",
                               "duplicate-other-protocol", "duplicate-other-metric", "duplicate-other-hop"};
        for (int i = 0; i < 18; ++i) QTest::newRow(cases[i]) << i;
    }
    void snapshotMismatchRejects() {
        QFETCH(int, fault);
        using namespace RouteApi;
        WindowsRouteMonitor monitor(9, nullptr);
        QVERIFY(monitor.beginExclusionBatch());
        for (quint32 i = 1; i <= 257; ++i)
            QVERIFY(monitor.addExclusionRoute(IPAddress(QHostAddress(0x0a1f0000u + i))));
        switch (fault) {
        case 0: rows.removeLast(); break;
        case 1: rows.append(MIB_IPFORWARD_ROW2(rows.last())); break;
        case 2: rows.first().NextHop.Ipv4.sin_addr.s_addr = htonl(0xc0a80102); break;
        case 3: ++rows.last().Metric; break;
        case 4: rows.last().Protocol = MIB_IPPROTO_LOCAL; break;
        case 5: rows.last().DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(0x0a1f1234); break;
        case 6: rows.last().DestinationPrefix.PrefixLength = 31; break;
        case 7: ++rows.last().InterfaceLuid.Value; break;
        case 8: rows.last().NextHop.Ipv4.sin_addr.s_addr = htonl(0xc0a80102); break;
        case 9: race = Race::PhysicalEvent; changeGatewayAfterSnapshot = &monitor; break;
        case 10: race = Race::LoseAfterPhysical; break;
        case 11: race = Race::LoseDuringFinal; break;
        case 12: rows.last().DestinationPrefix.Prefix.si_family = AF_INET6; break;
        case 13: rows.last().NextHop.si_family = AF_INET6; break;
        default: {
            auto duplicate = rows.last();
            if (fault == 14) ++duplicate.InterfaceLuid.Value;
            if (fault == 15) duplicate.Protocol = MIB_IPPROTO_LOCAL;
            if (fault == 16) ++duplicate.Metric;
            if (fault == 17) duplicate.NextHop.Ipv4.sin_addr.s_addr = htonl(0xc0a80102);
            rows.append(duplicate);
            break;
        }
        }
        QVERIFY(!monitor.finishExclusionBatch());
    }
    void ipv6RetainsPointRead_data() {
        QTest::addColumn<bool>("loss");
        QTest::newRow("mixed-valid") << false;
        QTest::newRow("mixed-lost-ipv6") << true;
    }
    void ipv6RetainsPointRead() {
        QFETCH(bool, loss);
        using namespace RouteApi;
        includeIpv6 = true;
        MIB_IPFORWARD_ROW2 gateway{};
        gateway.InterfaceLuid.Value = physicalLuid;
        gateway.DestinationPrefix.Prefix.si_family = AF_INET6;
        gateway.NextHop.si_family = AF_INET6;
        gateway.NextHop.Ipv6.sin6_addr.s6_addr[15] = 1;
        gateway.Protocol = MIB_IPPROTO_NETMGMT;
        gateway.Metric = 5;
        rows.append(gateway);
        WindowsRouteMonitor monitor(9, nullptr);
        QVERIFY(monitor.beginExclusionBatch());
        for (quint32 i = 1; i <= 257; ++i)
            QVERIFY(monitor.addExclusionRoute(IPAddress(QHostAddress(0x0a1f0000u + i))));
        QVERIFY(monitor.addExclusionRoute(IPAddress("2001:db8::1234")));
        QCOMPARE(receipts, 258);
        QVERIFY(rows.last().DestinationPrefix.Prefix.si_family == AF_INET6);
        if (loss) rows.removeLast();
        QCOMPARE(monitor.finishExclusionBatch(), !loss);
        QCOMPARE(receipts, 259); // Independent per-key verification of IPv6.
    }
    void snapshotFallback_data() {
        QTest::addColumn<int>("mode");
        QTest::newRow("late-own") << 0;
        QTest::newRow("busy-own") << 1;
        QTest::newRow("no-snapshot") << 2;
        QTest::newRow("no-registration") << 3;
    }
    void snapshotFallback() {
        QFETCH(int, mode);
        using namespace RouteApi;
        noRegistration = mode == 3;
        WindowsRouteMonitor monitor(9, nullptr);
        QVERIFY(monitor.beginExclusionBatch());
        for (quint32 i = 1; i <= 257; ++i)
            QVERIFY(monitor.addExclusionRoute(IPAddress(QHostAddress(0x0a1f0000u + i))));
        if (mode == 0) race = Race::LateOwn;
        if (mode == 1) race = Race::BusyOwn;
        if (mode == 2) race = Race::NoSnapshot;
        QVERIFY(monitor.finishExclusionBatch());
        QCOMPARE(tableReads, mode < 2 ? 4 : 2);
        QCOMPARE(receipts, mode == 0 ? 257 : 514);
    }
    void bulkDeleteHasIndependentAbsenceReceipt_data() {
        QTest::addColumn<bool>("late");
        QTest::newRow("before-verification") << false;
        QTest::newRow("after-absence-receipt") << true;
    }
    void bulkDeleteHasIndependentAbsenceReceipt() {
        QFETCH(bool, late);
        WindowsRouteMonitor monitor(9, nullptr);
        QVERIFY(monitor.beginExclusionBatch());
        for (quint32 i = 1; i <= 258; ++i)
            QVERIFY(monitor.addExclusionRoute(IPAddress(QHostAddress(0x0a1f0000u + i))));
        QVERIFY(monitor.finishExclusionBatch());
        auto old = RouteApi::rows.last();
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.deleteExclusionRoute(IPAddress(QHostAddress(0x0a1f0000u + 258))));
        if (late) {
            RouteApi::restoreAtFinalRead = old;
            RouteApi::race = RouteApi::Race::RestoreAfterDelete;
        } else {
            RouteApi::rows.append(old);
        }
        QVERIFY(!monitor.finishExclusionBatch());
    }
    void changedPhysicalInterfaceRejectsBatchAndRefreshesNextPhase() {
        WindowsRouteMonitor monitor(9, nullptr);
        const IPAddress first("10.31.0.1");
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(!monitor.beginExclusionBatch());
        QVERIFY(monitor.addExclusionRoute(first));
        RouteApi::rows.first().InterfaceLuid.Value = RouteApi::physicalLuid = 3;
        QVERIFY(!monitor.finishExclusionBatch());
        QVERIFY(!monitor.finishExclusionBatch());
        QVERIFY(monitor.deleteExclusionRoute(first));
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.addExclusionRoute(first));
        QVERIFY(monitor.finishExclusionBatch());
        QCOMPARE(RouteApi::countRoute(3, 0x0a1f0001), 1);
        QCOMPARE(RouteApi::countRoute(2, 0x0a1f0001), 0);
    }
    void staleUnchangedRouteRejectsBatch() {
        WindowsRouteMonitor monitor(9, nullptr);
        QVERIFY(monitor.addExclusionRoute(IPAddress("10.31.0.1")));
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.addExclusionRoute(IPAddress("10.31.0.2")));
        RouteApi::rows.removeAt(1);
        QVERIFY(!monitor.finishExclusionBatch());
        QVERIFY(monitor.deleteExclusionRoute(IPAddress("10.31.0.2")));
        QVERIFY(monitor.addExclusionRoute(IPAddress("10.31.0.1")));
    }
    void lostDeleteReceiptAndMetricFailureRejectBatch() {
        WindowsRouteMonitor monitor(9, nullptr);
        const IPAddress first("10.31.0.1");
        QVERIFY(monitor.addExclusionRoute(first));
        const auto row = RouteApi::rows.last();
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.deleteExclusionRoute(first));
        RouteApi::rows.append(row);
        QVERIFY(!monitor.finishExclusionBatch());
        QVERIFY(monitor.addExclusionRoute(first));
        QVERIFY(monitor.beginExclusionBatch());
        RouteApi::interfaceFailure = ERROR_ACCESS_DENIED;
        QVERIFY(!monitor.finishExclusionBatch());
        QVERIFY(!monitor.beginExclusionBatch());
        RouteApi::interfaceFailure = NO_ERROR;
        QVERIFY(monitor.beginExclusionBatch());
        RouteApi::retainDeletedRow = true;
        QVERIFY(!monitor.deleteExclusionRoute(first));
        QVERIFY(!monitor.finishExclusionBatch());
        RouteApi::retainDeletedRow = false;
        QVERIFY(monitor.deleteExclusionRoute(first));
    }
    void captureClonesChangeOnlyAtPhaseBoundary() {
        WindowsRouteMonitor monitor(9, nullptr);
        RouteApi::rows.append(RouteApi::capturedSourceRoute());
        QVERIFY(monitor.setDetaultRouteCapture(true));
        const IPAddress first("10.31.0.1");
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.finishExclusionBatch());
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 1);
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.addExclusionRoute(first));
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 1);
        QVERIFY(monitor.finishExclusionBatch());
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 0);
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.deleteExclusionRoute(first));
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 0);
        QVERIFY(monitor.finishExclusionBatch());
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 1);
    }
    void notificationWhileVerifyingRechecksAndStillReconciles() {
        WindowsRouteMonitor monitor(9, nullptr);
        const IPAddress first("10.31.0.1");
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.addExclusionRoute(first));
        RouteApi::notifyOnRead = &monitor;
        const int start = RouteApi::tableReads;
        QVERIFY(monitor.finishExclusionBatch());
        QVERIFY(RouteApi::tableReads >= start+2);
        RouteApi::rows.first().InterfaceLuid.Value = RouteApi::physicalLuid = 3;
        QTRY_COMPARE_WITH_TIMEOUT(RouteApi::countRoute(3, 0x0a1f0001), 1, 1500);
        QCOMPARE(RouteApi::countRoute(2, 0x0a1f0001), 0);
    }
    void concurrentCreateNeverClaimsPhysicalRoute() {
        const IPAddress address("10.31.0.1");
        WindowsRouteMonitor monitor(9, nullptr);
        QVERIFY(monitor.beginExclusionBatch());
        RouteApi::rows.append(RouteApi::capturedSourceRoute());
        const bool added = monitor.addExclusionRoute(address);
        QVERIFY(!monitor.finishExclusionBatch());
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.deleteExclusionRoute(address));
        QVERIFY(monitor.finishExclusionBatch());
        QCOMPARE(RouteApi::countRoute(2, 0x0a1f0001), 1);
        QVERIFY(!added);
    }
    void externalReplacementSurvivesRollbackAndTeardown() {
        const IPAddress address("10.31.0.1");
        {
            WindowsRouteMonitor monitor(9, nullptr);
            QVERIFY(monitor.beginExclusionBatch());
            QVERIFY(monitor.addExclusionRoute(address));
            RouteApi::rows.last() = RouteApi::capturedSourceRoute();
            QVERIFY(!monitor.finishExclusionBatch());
            QVERIFY(monitor.beginExclusionBatch());
            QVERIFY(!monitor.deleteExclusionRoute(address));
            QVERIFY(!monitor.finishExclusionBatch());
        }
        QCOMPARE(RouteApi::countRoute(2, 0x0a1f0001), 1);
    }
    void failedUndoDoesNotSkipRemainingDeletes() {
        WindowsRouteMonitor monitor(9, nullptr);
        const IPAddress first("10.31.0.1"), second("10.31.0.2");
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.addExclusionRoute(first));
        QVERIFY(monitor.addExclusionRoute(second));
        QVERIFY(monitor.finishExclusionBatch());
        QVERIFY(monitor.beginExclusionBatch());
        RouteApi::deleteFailure = ERROR_ACCESS_DENIED;
        QVERIFY(!monitor.deleteExclusionRoute(first));
        RouteApi::deleteFailure = NO_ERROR;
        QVERIFY(monitor.deleteExclusionRoute(second));
        QVERIFY(!monitor.finishExclusionBatch());
        QCOMPARE(RouteApi::countRoute(2, 0x0a1f0001), 1);
        QCOMPARE(RouteApi::countRoute(2, 0x0a1f0002), 0);
        QVERIFY(monitor.deleteExclusionRoute(first));
    }
    void failedUndoDoesNotSkipRemainingRestores() {
        WindowsRouteMonitor monitor(9, nullptr);
        const IPAddress first("10.31.0.1"), second("10.31.0.2");
        QVERIFY(monitor.beginExclusionBatch());
        RouteApi::createFailure = ERROR_ACCESS_DENIED;
        QVERIFY(!monitor.addExclusionRoute(first));
        RouteApi::createFailure = NO_ERROR;
        QVERIFY(monitor.addExclusionRoute(second));
        QVERIFY(!monitor.finishExclusionBatch());
        QCOMPARE(RouteApi::countRoute(2, 0x0a1f0002), 1);
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.addExclusionRoute(first));
        QVERIFY(monitor.finishExclusionBatch());
    }
    void failedBatchWriteRequiresRollbackAndFreshRead() {
        WindowsRouteMonitor monitor(9, nullptr);
        const IPAddress first("10.31.0.1"), second("10.31.0.2");
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.addExclusionRoute(first));
        RouteApi::loseCreatedRow = true;
        QVERIFY(!monitor.addExclusionRoute(second));
        QVERIFY(!monitor.finishExclusionBatch());
        RouteApi::loseCreatedRow = false;
        QVERIFY(monitor.beginExclusionBatch());
        QVERIFY(monitor.deleteExclusionRoute(second));
        QVERIFY(monitor.deleteExclusionRoute(first));
        QVERIFY(monitor.finishExclusionBatch());
        QCOMPARE(RouteApi::rows.size(), 1);
    }
    void creationFailureIsRejectedAndRetryIsIdempotent() {
        WindowsRouteMonitor monitor(9, nullptr);
        RouteApi::createFailure = ERROR_ACCESS_DENIED;
        QVERIFY(!monitor.addExclusionRoute(IPAddress("10.31.0.1")));
        QCOMPARE(RouteApi::rows.size(), 1);
        RouteApi::createFailure = NO_ERROR;
        QVERIFY(monitor.addExclusionRoute(IPAddress("10.31.0.1")));
        QVERIFY(monitor.addExclusionRoute(IPAddress("10.31.0.1")));
        QCOMPARE(RouteApi::rows.size(), 2);
    }
    void acknowledgedCreateWithoutReadbackIsRejected() {
        WindowsRouteMonitor monitor(9, nullptr);
        RouteApi::loseCreatedRow = true;
        QVERIFY(!monitor.addExclusionRoute(IPAddress("10.31.0.1")));
        RouteApi::loseCreatedRow = false;
        QVERIFY(monitor.addExclusionRoute(IPAddress("10.31.0.1")));
    }
    void interfaceQueryFailureCannotReuseStaleMetrics() {
        WindowsRouteMonitor monitor(9, nullptr);
        QVERIFY(monitor.addExclusionRoute(IPAddress("10.31.0.1")));
        RouteApi::interfaceFailure = ERROR_ACCESS_DENIED;
        QVERIFY(!monitor.addExclusionRoute(IPAddress("10.31.0.2")));
        QCOMPARE(RouteApi::rows.size(), 2);
        RouteApi::interfaceFailure = NO_ERROR;
        QVERIFY(monitor.addExclusionRoute(IPAddress("10.31.0.2")));
    }
    void failedDeleteRetainsOwnershipForRetry() {
        WindowsRouteMonitor monitor(9, nullptr);
        QVERIFY(monitor.addExclusionRoute(IPAddress("10.31.0.1")));
        RouteApi::deleteFailure = ERROR_ACCESS_DENIED;
        QVERIFY(!monitor.deleteExclusionRoute(IPAddress("10.31.0.1")));
        QCOMPARE(RouteApi::rows.size(), 2);
        RouteApi::deleteFailure = NO_ERROR;
        QVERIFY(monitor.deleteExclusionRoute(IPAddress("10.31.0.1")));
        QVERIFY(monitor.deleteExclusionRoute(IPAddress("10.31.0.1")));
        QCOMPARE(RouteApi::rows.size(), 1);
    }
    void successfulDeleteWithoutAbsenceReadbackRetainsOwnershipForRetry() {
        WindowsRouteMonitor monitor(9, nullptr);
        QVERIFY(monitor.addExclusionRoute(IPAddress("10.31.0.1")));
        RouteApi::retainDeletedRow = true;
        QVERIFY(!monitor.deleteExclusionRoute(IPAddress("10.31.0.1")));
        QCOMPARE(RouteApi::rows.size(), 2);
        RouteApi::retainDeletedRow = false;
        QVERIFY(monitor.deleteExclusionRoute(IPAddress("10.31.0.1")));
        QCOMPARE(RouteApi::rows.size(), 1);
    }
    void exactPhysicalRouteIsPreserved() {
        auto physical = RouteApi::rows.first();
        physical.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(0x0a1f0001);
        physical.DestinationPrefix.PrefixLength = 32;
        RouteApi::rows.append(physical);
        WindowsRouteMonitor monitor(9, nullptr);
        QVERIFY(monitor.addExclusionRoute(IPAddress("10.31.0.1")));
        QVERIFY(monitor.deleteExclusionRoute(IPAddress("10.31.0.1")));
        QCOMPARE(RouteApi::rows.size(), 2);
    }
    void capturedRouteRequiresReadbackBeforeOwnership() {
        WindowsRouteMonitor monitor(9, nullptr);
        RouteApi::rows.append(RouteApi::capturedSourceRoute());
        monitor.setDetaultRouteCapture(true);

        RouteApi::loseCreatedRow = true;
        monitor.routeChanged();
        QTest::qWait(450);
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 0);

        RouteApi::loseCreatedRow = false;
        monitor.routeChanged();
        QTest::qWait(450);
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 1);
        monitor.setDetaultRouteCapture(false);
    }
    void capturedRouteDeleteKeepsOwnershipUntilAbsenceReadback() {
        WindowsRouteMonitor monitor(9, nullptr);
        RouteApi::rows.append(RouteApi::capturedSourceRoute());
        monitor.setDetaultRouteCapture(true);
        monitor.routeChanged();
        QTest::qWait(450);
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 1);

        for (int i = RouteApi::rows.size() - 1; i >= 0; --i) {
            if (RouteApi::rows.at(i).InterfaceLuid.Value == 2 &&
                RouteApi::rows.at(i).DestinationPrefix.PrefixLength == 32) {
                RouteApi::rows.removeAt(i);
            }
        }
        RouteApi::retainDeletedRow = true;
        monitor.routeChanged();
        QTest::qWait(450);
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 1);

        RouteApi::retainDeletedRow = false;
        monitor.routeChanged();
        QTest::qWait(450);
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 0);
    }
    void disablingCaptureRetainsFailedCloneForRetry() {
        WindowsRouteMonitor monitor(9, nullptr);
        RouteApi::rows.append(RouteApi::capturedSourceRoute());
        monitor.setDetaultRouteCapture(true);
        monitor.routeChanged();
        QTest::qWait(450);
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 1);

        RouteApi::retainDeletedRow = true;
        QVERIFY(!monitor.setDetaultRouteCapture(false));
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 1);

        RouteApi::retainDeletedRow = false;
        QVERIFY(monitor.setDetaultRouteCapture(false));
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 0);
    }
    void notificationDuringSnapshotIsNotLost() {
        WindowsRouteMonitor monitor(9, nullptr);
        QVERIFY(monitor.addExclusionRoute(IPAddress("10.31.0.1")));
        QCOMPARE(RouteApi::rows.size(), 2);
        const int initialReads = RouteApi::tableReads;
        RouteApi::changeGatewayAfterSnapshot = &monitor;
        monitor.notifyRouteChanged();
        // The notification targets a newer gateway than the table being read.
        QTRY_VERIFY_WITH_TIMEOUT(RouteApi::tableReads >= initialReads + 2, 1400);
        QCOMPARE(RouteApi::rows.size(), 2);
        QCOMPARE(RouteApi::countRoute(2, 0x0a1f0001), 1);
        QCOMPARE(ntohl(RouteApi::rows.last().NextHop.Ipv4.sin_addr.s_addr), 0xc0a80102u);
    }
    void routeChangeFailureSchedulesRetry() {
        WindowsRouteMonitor monitor(9, nullptr);
        RouteApi::rows.append(RouteApi::capturedSourceRoute());
        monitor.setDetaultRouteCapture(true);

        RouteApi::createFailure = ERROR_ACCESS_DENIED;
        monitor.routeChanged();
        QTest::qWait(450);
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 0);

        RouteApi::createFailure = NO_ERROR;
        QTest::qWait(500);
        QCOMPARE(RouteApi::countRoute(9, 0x0a1f0001), 1);
        monitor.setDetaultRouteCapture(false);
    }
};
QTEST_GUILESS_MAIN(WindowsRouteMonitorTests)
#include "test_windows_route_monitor.moc"
