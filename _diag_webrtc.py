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

js = r"""
(function(){
  window.__ips = [];
  try {
    var pc = new RTCPeerConnection({iceServers:[{urls:'stun:stun.l.google.com:19302'}]});
    pc.createDataChannel('');
    pc.onicecandidate = function(e){
      if (e.candidate) window.__ips.push(e.candidate.candidate);
    };
    pc.createOffer().then(function(o){ return pc.setLocalDescription(o); });
    return 'started';
  } catch(e) { return 'ERR:' + e; }
})();
"""

def check():
    page.runJavaScript(js, print)
    QTimer.singleShot(3000, check2)

def check2():
    page.runJavaScript("JSON.stringify(window.__ips)", print)
    QTimer.singleShot(500, app.quit)

view.setUrl(QUrl("about:blank"))
QTimer.singleShot(500, check)
app.exec()
