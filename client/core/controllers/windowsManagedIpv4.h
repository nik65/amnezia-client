#pragma once

// Included only in the Windows controller translation unit. No DNS server,
// interface, search suffix, provider GUID or cache override is supplied.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <QCoreApplication>
#include <QDeadlineTimer>
#include <QDebug>
#include <QHostInfo>
#include <QUrl>
#include <QWinEventNotifier>
#include <functional>
#include <memory>
#include <utility>

class WindowsManagedIpv4 final
{
    // One native request at a time. The weak reference below also fences a
    // provider whose cancellation raced completion. No queued DNS work.
    struct Native {
        OVERLAPPED ov{};
        ADDRINFOEXW hints{};
        PADDRINFOEXW result = nullptr;
        HANDLE cancel = nullptr;
        PTP_WAIT reap = nullptr;
        QString name;
        bool started = false;
        bool pending = false;
        std::shared_ptr<int> lease;

        static void CALLBACK drained(PTP_CALLBACK_INSTANCE, void *ctx, PTP_WAIT, TP_WAIT_RESULT)
        {
            // No GUI objects, logging, or application callbacks on this path.
            std::unique_ptr<Native> orphan(static_cast<Native *>(ctx));
            GetAddrInfoExOverlappedResult(&orphan->ov);
        }

        ~Native()
        {
            if (reap) CloseThreadpoolWait(reap);
            if (result) FreeAddrInfoExW(result);
            if (ov.hEvent) CloseHandle(ov.hEvent);
            if (started) WSACleanup();
        }

        int submit()
        {
            WSADATA data{};
            const int startup = WSAStartup(MAKEWORD(2, 2), &data);
            if (startup) return startup;
            started = true;
            ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!ov.hEvent) return WSAENOBUFS;
            reap = CreateThreadpoolWait(drained, this, nullptr);
            if (!reap) return WSAENOBUFS;
            hints.ai_family = AF_INET;
            const int rc = GetAddrInfoExW(reinterpret_cast<const wchar_t *>(name.utf16()),
                                          nullptr, NS_DNS, nullptr, &hints, &result,
                                          nullptr, &ov, nullptr, &cancel);
            pending = rc == WSA_IO_PENDING;
            return rc;
        }
    };

    QWinEventNotifier notifier;
    std::unique_ptr<Native> active;
    std::weak_ptr<int> lease;
    quint64 serial = 0;
    QDeadlineTimer expiry;
    std::function<void(const QHostInfo &)> deliver;
    std::function<void()> timedOut;

    void queueFinish(int code)
    {
        const auto id = serial;
        QMetaObject::invokeMethod(&notifier, [this, id, code] {
            if (id != serial || !deliver) return;
            if (expiry.hasExpired()) {
                auto timeout = std::move(timedOut);
                cancel();
                timeout();
                return;
            }
            QHostInfo info;
            QList<QHostAddress> list;
            if (code == 0 && active) {
                for (auto *p = active->result; p; p = p->ai_next) {
                    if (!p->ai_addr || p->ai_family != AF_INET ||
                        p->ai_addrlen < sizeof(sockaddr_in) || p->ai_addr->sa_family != AF_INET) {
                        list.clear();
                        break;
                    }
                    const auto *v4 = reinterpret_cast<const sockaddr_in *>(p->ai_addr);
                    const QHostAddress ip(ntohl(v4->sin_addr.s_addr));
                    if (!list.contains(ip)) list.append(ip);
                }
            }
            if (!list.isEmpty()) {
                info.setAddresses(list);
            } else {
                info.setError(code == WSAHOST_NOT_FOUND || code == WSANO_DATA || code == WSATRY_AGAIN
                                      ? QHostInfo::HostNotFound : QHostInfo::UnknownError);
                qDebug() << "Managed IPv4 lookup failed, status" << code;
            }
            auto done = std::move(deliver);
            cancel();
            done(info);
        }, Qt::QueuedConnection);
    }

public:
    WindowsManagedIpv4()
    {
        QObject::connect(&notifier, &QWinEventNotifier::activated, &notifier, [this] {
            if (!active || !active->pending || WaitForSingleObject(active->ov.hEvent, 0) != WAIT_OBJECT_0)
                return;
            notifier.setEnabled(false);
            active->pending = false;
            queueFinish(GetAddrInfoExOverlappedResult(&active->ov));
        });
        QObject::connect(QCoreApplication::instance(), &QCoreApplication::aboutToQuit,
                         &notifier, [this] { cancel(); });
    }

    ~WindowsManagedIpv4() { cancel(); }

    void cancel()
    {
        ++serial;
        deliver = {};
        timedOut = {};
        notifier.setEnabled(false);
        if (notifier.handle()) notifier.setHandle(nullptr);
        auto op = std::move(active);
        if (!op || !op->pending) return;
        if (WaitForSingleObject(op->ov.hEvent, 0) != WAIT_OBJECT_0 && op->cancel) {
            const int rc = GetAddrInfoExCancel(&op->cancel);
            if (rc) qDebug() << "Managed IPv4 cancellation status" << rc;
        }
        if (WaitForSingleObject(op->ov.hEvent, 0) == WAIT_OBJECT_0) {
            GetAddrInfoExOverlappedResult(&op->ov);
        } else {
            // The request, event and result pointer must outlive the provider.
            auto *tail = op.release();
            SetThreadpoolWait(tail->reap, tail->ov.hEvent, nullptr);
        }
    }

    void lookup(const QString &domain, QDeadlineTimer until, std::function<void()> timeout,
                std::function<void(const QHostInfo &)> callback)
    {
        cancel();
        expiry = until;
        timedOut = std::move(timeout);
        deliver = std::move(callback);
        const QByteArray ace = QUrl::toAce(domain);
        if (expiry.hasExpired() || ace.isEmpty() || ace.contains('\0') || !lease.expired()) {
            queueFinish(WSAEINVAL);
            return;
        }
        active = std::make_unique<Native>();
        active->lease = std::make_shared<int>(0);
        lease = active->lease;
        active->name = QString::fromLatin1(ace);
        const int code = active->submit();
        if (active->pending) {
            notifier.setHandle(active->ov.hEvent);
            notifier.setEnabled(true);
        } else {
            queueFinish(code);
        }
    }
};
