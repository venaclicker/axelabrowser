import os
os.environ.setdefault(
    "QTWEBENGINE_CHROMIUM_FLAGS",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp "
    "--webrtc-ip-handling-policy=disable_non_proxied_udp"
)
import sys, re
from PySide6.QtWidgets import QApplication
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWebEngineCore import QWebEngineProfile, QWebEnginePage, QWebEngineUrlRequestInterceptor
from PySide6.QtCore import QUrl, QTimer

app = QApplication(sys.argv)
profile = QWebEngineProfile("AxelaProfile", None)
default_ua = profile.httpUserAgent() or QWebEngineProfile.defaultProfile().httpUserAgent()
clean_ua = re.sub(r"QtWebEngine/\S+\s+", "", default_ua)
profile.setHttpUserAgent(clean_ua)
print("UA set to:", clean_ua)

class Interceptor(QWebEngineUrlRequestInterceptor):
    def interceptRequest(self, info):
        headers = info.httpHeaders()
        h = {bytes(k).decode(): bytes(v).decode() for k, v in headers.items()}
        print("sec-ch-ua:", h.get("sec-ch-ua"), "| UA:", h.get("User-Agent"))

interceptor = Interceptor()
profile.setUrlRequestInterceptor(interceptor)

view = QWebEngineView()
page = QWebEnginePage(profile, view)
view.setPage(page)

def check():
    QTimer.singleShot(1500, app.quit)

view.setUrl(QUrl("https://httpbin.org/headers"))
QTimer.singleShot(1000, check)
app.exec()
