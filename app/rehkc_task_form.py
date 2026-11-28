"""Human-entered task requirements, projected through the existing TaskContract."""
import re
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QIntValidator
from PyQt5.QtWidgets import (QWidget,QVBoxLayout,QHBoxLayout,QTableWidget,QLineEdit,
    QPushButton,QComboBox,QLabel,QCheckBox,QHeaderView)
from rea_task_contract import TaskContract,ENGINES

LABELS={'':'Serbest','ghidra':'Ghidra','ida':'IDA','radare2':'radare2','retdec':'RetDec'}


class TaskRequirementsForm(QWidget):
    def __init__(self,parent=None):
        super().__init__(parent)
        self.locked=False;self.loading=False;self.original=None
        layout=QVBoxLayout(self);layout.setContentsMargins(0,0,0,0)
        self.table=QTableWidget(0,2);self.table.setObjectName('task_functions')
        self.table.setHorizontalHeaderLabels(['Fonksiyon / adres','Girdi (signed int32)'])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setMaximumHeight(104);self.table.setMinimumHeight(76)
        layout.addWidget(self.table)
        row=QHBoxLayout();self.add_button=QPushButton('Fonksiyon ekle');self.remove_button=QPushButton('Satırı sil')
        self.engine=QComboBox();self.engine.setObjectName('required_engine')
        for key,label in LABELS.items():self.engine.addItem(label,key)
        row.addWidget(self.add_button);row.addWidget(self.remove_button);row.addStretch()
        row.addWidget(QLabel('Zorunlu motor'));row.addWidget(self.engine);layout.addLayout(row)
        alternatives=QHBoxLayout();alternatives.addWidget(QLabel('Açıkça izinli alternatifler:'))
        self.alternatives={}
        for key in ENGINES:
            box=QCheckBox(LABELS[key]);box.setObjectName('alternative_'+key)
            self.alternatives[key]=box;alternatives.addWidget(box);box.toggled.connect(self.changed)
        alternatives.addStretch();layout.addLayout(alternatives)
        self.summary=QLabel();self.summary.setObjectName('task_requirements_summary')
        self.summary.setTextFormat(Qt.PlainText);self.summary.setWordWrap(True)
        self.summary.setTextInteractionFlags(Qt.TextSelectableByMouse);layout.addWidget(self.summary)
        self.add_button.clicked.connect(lambda:self.add_row())
        self.remove_button.clicked.connect(self.remove_row)
        self.engine.currentIndexChanged.connect(self.engine_changed)
        self.reset()

    def fields(self,row):return self.table.cellWidget(row,0),self.table.cellWidget(row,1)

    def add_row(self,procedure='',argument=''):
        if self.locked or self.table.rowCount()>=16:return
        row=self.table.rowCount();self.table.insertRow(row)
        proc=QLineEdit(str(procedure));proc.setPlaceholderText('Ör. checksum veya 0x40113f')
        arg=QLineEdit(str(argument));arg.setPlaceholderText('Ör. 3')
        arg.setValidator(QIntValidator(-(2**31),2**31-1,arg))
        for column,edit in enumerate((proc,arg)):
            edit.setObjectName(('procedure_' if column==0 else 'argument_')+str(row))
            self.table.setCellWidget(row,column,edit);edit.textChanged.connect(self.changed)
        self.table.setCurrentCell(row,0);self.changed()

    def remove_row(self):
        if self.locked:return
        row=self.table.currentRow()
        if row<0:row=self.table.rowCount()-1
        if row>=0:self.table.removeRow(row)
        self.changed()

    def engine_changed(self):
        primary=self.engine.currentData()
        for key,box in self.alternatives.items():
            if not primary or key==primary:box.setChecked(False)
        self.changed()

    def changed(self,*unused):
        if self.loading:return
        self.original=None
        for row in range(self.table.rowCount()):
            for edit in self.fields(row):edit.setStyleSheet('');edit.setToolTip('')
        self.update_summary();self.set_locked(self.locked)

    def set_locked(self,locked):
        self.locked=locked
        self.add_button.setEnabled(not locked and self.table.rowCount()<16)
        self.remove_button.setEnabled(not locked and self.table.rowCount()>0)
        self.engine.setEnabled(not locked)
        for key,box in self.alternatives.items():box.setEnabled(not locked and bool(self.engine.currentData()) and key!=self.engine.currentData())
        for row in range(self.table.rowCount()):
            for edit in self.fields(row):edit.setReadOnly(locked)

    def reset(self):
        self.loading=True;self.locked=False;self.original=None
        self.table.setRowCount(0);self.engine.setCurrentIndex(0)
        for box in self.alternatives.values():box.setChecked(False)
        self.add_row();self.loading=False;self.changed()

    def has_requirements(self):
        return bool(self.engine.currentData() or self.table.rowCount()>1 or
            any(e.text().strip() for row in range(self.table.rowCount()) for e in self.fields(row)))

    def fail(self,row,column,message):
        edit=self.table.cellWidget(row,column);edit.setStyleSheet('border: 1px solid #d55;')
        edit.setToolTip(message);edit.setFocus();self.table.setCurrentCell(row,column)
        raise ValueError(f'Satır {row+1}: '+message)

    def build(self,target_sha256):
        functions=[]
        for row in range(self.table.rowCount()):
            proc,arg=self.fields(row);name=proc.text().strip();text=arg.text().strip()
            if not name and not text and self.table.rowCount()==1:continue
            if not name:self.fail(row,0,'Fonksiyon veya adres gerekli.')
            if not text:self.fail(row,1,'Girdi gerekli.')
            if not re.fullmatch('[+-]?[0-9]+',text) or not arg.hasAcceptableInput():
                self.fail(row,1,'-2147483648 ile 2147483647 arasında bir tam sayı girin.')
            function=dict(procedure=name,arguments=[int(text)])
            try:TaskContract.create(target_sha256,[function])
            except ValueError:self.fail(row,0,'Geçerli bir sembol adı veya 0x ile başlayan adres girin.')
            functions.append(function)
        primary=self.engine.currentData();alternatives=[key for key,box in self.alternatives.items() if box.isChecked()]
        if not functions and not primary:return None
        try:return TaskContract.create(target_sha256,functions,primary,alternatives).document
        except ValueError as exc:
            if 'Duplicate' in str(exc):raise ValueError('Aynı fonksiyon ve girdi iki kez eklenemez.') from exc
            raise

    def set_document(self,document):
        parsed=TaskContract.parse(document).document if document is not None else None
        self.reset()
        if parsed is None:return
        self.loading=True;self.table.setRowCount(0)
        for function in parsed['functions']:
            self.add_row(function['procedure'],', '.join(map(str,function['arguments'])))
        self.engine.setCurrentIndex(self.engine.findData(parsed['required_engine']))
        for key,box in self.alternatives.items():box.setChecked(key in parsed['alternative_engines'])
        self.original=parsed;self.loading=False;self.update_summary();self.set_locked(self.locked)

    def update_summary(self):
        if self.original:
            functions=[f["procedure"]+'('+', '.join(map(str,f['arguments']))+')' for f in self.original['functions']]
            legacy=any(len(f['arguments'])!=1 for f in self.original['functions'])
        else:
            functions=[p.text().strip()+'('+a.text().strip()+')' for p,a in
                (self.fields(row) for row in range(self.table.rowCount())) if p.text().strip() or a.text().strip()]
            legacy=False
        text=('; '.join(functions) if functions else 'Fonksiyon/girdi şartı yok')+' — motor: '+self.engine.currentText()
        alternatives=[LABELS[key] for key,box in self.alternatives.items() if box.isChecked()]
        text+=' — alternatif: '+(', '.join(alternatives) if alternatives else 'yok')
        if legacy:text+='\nEski kayıt: çoklu/boş girdi listesi aynen, salt okunur gösteriliyor.'
        self.summary.setText(text)
