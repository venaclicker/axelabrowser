import sys
from PySide6.QtWidgets import QApplication
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWebEngineCore import QWebEngineProfile, QWebEnginePage, QWebEngineSettings, QWebEngineUrlRequestInterceptor
from PySide6.QtCore import QUrl, QTimer

app = QApplication(sys.argv)
profile = QWebEngineProfile("AxelaProfile", None)
profile.setHttpUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36")

class Interceptor(QWebEngineUrlRequestInterceptor):
    def interceptRequest(self, info):
        headers = info.httpHeaders()
        print("HEADERS:", {bytes(k).decode(): bytes(v).decode() for k, v in headers.items()})

interceptor = Interceptor()
profile.setUrlRequestInterceptor(interceptor)

view = QWebEngineView()
page = QWebEnginePage(profile, view)
view.setPage(page)

def check():
    js = "navigator.userAgent"
    page.runJavaScript(js, print)
    QTimer.singleShot(2000, app.quit)

view.setUrl(QUrl("https://httpbin.org/headers"))
QTimer.singleShot(1500, check)
app.exec()
