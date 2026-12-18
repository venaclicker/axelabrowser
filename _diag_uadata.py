import sys
from PySide6.QtWidgets import QApplication
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWebEngineCore import QWebEngineProfile, QWebEnginePage
from PySide6.QtCore import QUrl, QTimer

app = QApplication(sys.argv)
profile = QWebEngineProfile.defaultProfile()
view = QWebEngineView()
page = QWebEnginePage(profile, view)
view.setPage(page)

js = "JSON.stringify(navigator.userAgentData && navigator.userAgentData.brands)"

def check():
    page.runJavaScript(js, print)
    QTimer.singleShot(1200, app.quit)

view.setUrl(QUrl("about:blank"))
QTimer.singleShot(500, check)
app.exec()
