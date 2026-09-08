import sys
import ctypes
import os
from PySide6.QtWidgets import QApplication, QMainWindow, QTabWidget, QVBoxLayout, QWidget, QLineEdit, QHBoxLayout, QPushButton
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWebEngineCore import QWebEngineProfile, QWebEngineSettings, QWebEnginePage
from PySide6.QtCore import QUrl, Qt

# Constants
WDA_EXCLUDEFROMCAPTURE = 0x00000011
user32 = ctypes.windll.user32

class Axela(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Axela")
        self.resize(1024, 768)

        # 1. Persistent Profile
        # Storage path for cookies, history, logins
        storage_path = os.path.join(os.getcwd(), "axela_data")
        self.profile = QWebEngineProfile("AxelaProfile", self)
        self.profile.setPersistentStoragePath(storage_path)
        self.profile.setPersistentCookiesPolicy(QWebEngineProfile.AllowPersistentCookies)
        
        # Enable features
        settings = self.profile.settings()
        settings.setAttribute(QWebEngineSettings.JavascriptEnabled, True)
        settings.setAttribute(QWebEngineSettings.LocalStorageEnabled, True)
        settings.setAttribute(QWebEngineSettings.FullScreenSupportEnabled, True)
        settings.setAttribute(QWebEngineSettings.WebGLEnabled, True)
        
        # Set User-Agent
        self.profile.setHttpUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36")

        # 2. Tabs
        self.tabs = QTabWidget()
        self.tabs.setTabsClosable(True)
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.currentChanged.connect(self.update_url_bar_on_tab_change)

        # 3. URL Bar and New Tab Button
        self.url_bar = QLineEdit()
        self.url_bar.setReadOnly(True) # Make read-only
        
        self.btn_new_tab = QPushButton("+")
        self.btn_new_tab.setFixedWidth(30) # Add fixed width
        self.btn_new_tab.clicked.connect(lambda: self.add_new_tab(QUrl("https://www.google.com"), "Google"))

        # Proper layout setup
        container = QWidget()
        layout = QVBoxLayout(container)
        
        url_layout = QHBoxLayout()
        url_layout.addWidget(self.url_bar)
        url_layout.addWidget(self.btn_new_tab)
        
        layout.addLayout(url_layout)
        layout.addWidget(self.tabs)
        self.setCentralWidget(container)

        self.add_new_tab(QUrl("https://www.google.com"), "Google")
        
        # Apply stealth immediately
        self.apply_stealth()

    def add_new_tab(self, qurl=None, label="New Tab"):
        browser = QWebEngineView()
        # Create a page with our persistent profile and set it to the browser
        page = QWebEnginePage(self.profile, browser)
        browser.setPage(page)
        
        if qurl:
            browser.setUrl(qurl)
        
        index = self.tabs.addTab(browser, label)
        self.tabs.setCurrentIndex(index)
        browser.urlChanged.connect(lambda q, b=browser: self.update_url_bar(b, q))
        browser.titleChanged.connect(lambda t, b=browser: self.update_tab_title(b, t))

    def update_url_bar(self, browser, qurl):
        # Only update if this is the active tab
        if browser == self.tabs.currentWidget():
            self.url_bar.setText(qurl.toString())

    def update_url_bar_on_tab_change(self, index):
        browser = self.tabs.widget(index)
        if browser:
            self.url_bar.setText(browser.url().toString())

    def update_tab_title(self, browser, title):
        index = self.tabs.indexOf(browser)
        self.tabs.setTabText(index, title)

    def close_tab(self, index):
        if self.tabs.count() > 1:
            self.tabs.removeTab(index)

    def apply_stealth(self):
        hwnd = int(self.winId())
        result = user32.SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)
        if not result:
            print(f"Failed to apply stealth. Error: {ctypes.GetLastError()}")

if __name__ == "__main__":
    app = QApplication(sys.argv)
    browser = Axela()
    browser.show()
    sys.exit(app.exec())
