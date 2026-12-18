import sys
from PySide6.QtWidgets import QApplication
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWebEngineCore import QWebEngineProfile, QWebEnginePage, QWebEngineSettings
from PySide6.QtCore import QUrl, QTimer

app = QApplication(sys.argv)
profile = QWebEngineProfile.defaultProfile()
profile.settings().setAttribute(QWebEngineSettings.WebGLEnabled, True)
view = QWebEngineView()
page = QWebEnginePage(profile, view)
view.setPage(page)

js = r"""
(function(){
  try {
    var c = document.createElement('canvas');
    var gl = c.getContext('webgl') || c.getContext('experimental-webgl');
    if (!gl) return 'no-webgl-context';
    var dbg = gl.getExtension('WEBGL_debug_renderer_info');
    var vendor = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
    var renderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
    return vendor + ' :: ' + renderer;
  } catch(e) { return 'ERR:' + e; }
})();
"""

def check():
    page.runJavaScript(js, print)
    QTimer.singleShot(1500, app.quit)

view.setUrl(QUrl("about:blank"))
QTimer.singleShot(500, check)
app.exec()
