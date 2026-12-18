import sys, time
from PySide6.QtWidgets import QApplication
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWebEngineCore import QWebEngineProfile, QWebEnginePage
from PySide6.QtNetwork import QNetworkProxy
from PySide6.QtCore import QUrl, QTimer

app = QApplication(sys.argv)
profile = QWebEngineProfile("AxelaProfile", None)
view = QWebEngineView()
page = QWebEnginePage(profile, view)
view.setPage(page)

# Start with NoProxy
QNetworkProxy.setApplicationProxy(QNetworkProxy(QNetworkProxy.NoProxy))

def load1():
    view.setUrl(QUrl("https://httpbin.org/ip"))

def get1():
    page.toPlainText(lambda t: print("BEFORE proxy change:", t.strip()))
    # Now switch proxy AFTER the profile/page already existed
    QNetworkProxy.setApplicationProxy(QNetworkProxy(QNetworkProxy.Socks5Proxy, "127.0.0.1", 19999))
    QTimer.singleShot(500, load2)

def load2():
    view.setUrl(QUrl("https://httpbin.org/ip"))
    QTimer.singleShot(3000, get2)

def get2():
    page.toPlainText(lambda t: print("AFTER proxy change (should fail/hang if socks unreachable, proving proxy IS applied):", t.strip()))
    QTimer.singleShot(500, app.quit)

QTimer.singleShot(300, load1)
QTimer.singleShot(2500, get1)
app.exec()
