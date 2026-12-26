
APP_STYLE = """
QMainWindow, QWidget {
    background-color: #090D12;
    color: #E5EAEF;
    font-family: Segoe UI;
    font-size: 12px;
}

QFrame#Sidebar {
    background-color: #0D141B;
    border-right: 1px solid #202B35;
}

QLabel#Brand {
    color: #45F0A5;
    font-size: 22px;
    font-weight: 800;
    letter-spacing: 1px;
}

QLabel#PageTitle {
    color: #F2F7FA;
    font-size: 23px;
    font-weight: 700;
}

QLabel#Subtitle {
    color: #82909E;
    font-size: 11px;
}

QPushButton#NavButton {
    background-color: transparent;
    color: #9BAAB7;
    border: none;
    border-radius: 6px;
    padding: 10px;
    text-align: left;
    font-size: 12px;
}

QPushButton#NavButton:hover {
    background-color: #17232D;
    color: #FFFFFF;
}

QPushButton#NavButton:checked {
    background-color: #123528;
    color: #45F0A5;
    border-left: 3px solid #45F0A5;
}

QFrame#MetricCard {
    background-color: #111A23;
    border: 1px solid #263542;
    border-radius: 9px;
}

QLabel#MetricValue {
    color: #45F0A5;
    font-size: 25px;
    font-weight: 700;
}

QLabel#MetricTitle {
    color: #91A0AD;
    font-size: 10px;
    font-weight: 600;
}

QFrame#ContentCard {
    background-color: #111A23;
    border: 1px solid #263542;
    border-radius: 10px;
}

QLabel#SectionTitle {
    color: #EAF2F6;
    font-size: 14px;
    font-weight: 700;
}

QLabel#StatusOnline {
    color: #45F0A5;
    font-weight: 700;
    font-size: 11px;
}

QPushButton#PrimaryButton {
    background-color: #19B879;
    color: #06130D;
    border: none;
    border-radius: 6px;
    padding: 9px 15px;
    font-weight: 700;
}

QPushButton#PrimaryButton:hover {
    background-color: #45F0A5;
}

QPushButton#SecondaryButton {
    background-color: #17232D;
    color: #DCE5EB;
    border: 1px solid #30414F;
    border-radius: 6px;
    padding: 8px 13px;
}

QPushButton#SecondaryButton:hover {
    background-color: #223440;
}

QTableWidget {
    background-color: #0D151D;
    alternate-background-color: #111D27;
    color: #DCE5EB;
    border: 1px solid #263542;
    border-radius: 7px;
    gridline-color: #263542;
    font-size: 10px;
    selection-background-color: #174D39;
    selection-color: #FFFFFF;
}

QHeaderView::section {
    background-color: #17232D;
    color: #45F0A5;
    padding: 7px;
    border: none;
    border-bottom: 1px solid #30414F;
    font-weight: 700;
    font-size: 10px;
}

QScrollBar:vertical {
    background: #0D151D;
    width: 8px;
}

QScrollBar::handle:vertical {
    background: #30414F;
    border-radius: 4px;
}

QScrollBar::add-line:vertical,
QScrollBar::sub-line:vertical {
    height: 0px;
}
"""
