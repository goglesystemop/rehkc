/* Source-known, CRT-free W5-C fixture. All paths are supplied by the sealed
 * native acceptance profile, never by a model. Windows calls use x64 MS ABI.
 * A Linux gcc can emit the instruction assembly; the build driver uses the
 * existing MinGW binutils to assemble/link the actual PE. No ELF is executed
 * on Windows and no system compiler/SDK installation is needed there. */
typedef unsigned int U32;
typedef unsigned short U16;
typedef void *H;
#define API __attribute__((ms_abi))
#define DECL(ret,name,args) extern ret API name args
DECL(H,GetStdHandle,(U32));
DECL(int,ReadFile,(H,void*,U32,U32*,void*));
DECL(int,WriteFile,(H,const void*,U32,U32*,void*));
DECL(void,ExitProcess,(U32));
DECL(U32,GetEnvironmentVariableA,(const char*,char*,U32));
DECL(int,SetEnvironmentVariableA,(const char*,const char*));
DECL(H,CreateFileA,(const char*,U32,U32,void*,U32,U32,H));
DECL(U32,SetFilePointer,(H,int,void*,U32));
DECL(int,CloseHandle,(H));
DECL(int,RegCreateKeyExA,(H,const char*,U32,char*,U32,U32,void*,H*,U32*));
DECL(int,RegSetValueExA,(H,const char*,U32,U32,const void*,U32));
DECL(int,RegQueryValueExA,(H,const char*,void*,U32*,void*,U32*));
DECL(int,RegDeleteValueA,(H,const char*));
DECL(int,RegCloseKey,(H));
DECL(int,RegDeleteKeyA,(H,const char*));
DECL(H,LoadLibraryExA,(const char*,H,U32));
DECL(void*,GetProcAddress,(H,const char*));
DECL(int,FreeLibrary,(H));
DECL(U32,GetModuleFileNameA,(H,char*,U32));
DECL(void,Sleep,(U32));
DECL(U32,WaitForSingleObject,(H,U32));
DECL(int,GetExitCodeProcess,(H,U32*));
typedef struct { U32 cb; char *reserved,*desktop,*title; U32 x,y,sx,sy,cx,cy,fill,flags; U16 show,extra; void *pExtra; H in,out,err; } STARTUP;
typedef struct { H process,thread; U32 pid,tid; } PROCESS;
DECL(int,CreateProcessA,(const char*,char*,void*,void*,int,U32,void*,const char*,STARTUP*,PROCESS*));
static char root[768],id[65],file[800],dll[800],registry[160],self[1024],readback[8],child_mode[4];
static STARTUP startup;
static PROCESS child;
static const char bytes[8]={'R','E','A','-','W','5','C','\n'};
static U32 inputs[3][2]={{1,4},{7,3},{11,2}};
volatile U32 rea_fixture_cell;

static void fail(U32 code) { ExitProcess(code); }
static void path(char *out,const char *first,const char *last,U32 cap) {
    U32 n=0;
    while(*first){if(n+1>=cap)fail(90);out[n++]=*first++;}
    while(*last){if(n+1>=cap)fail(91);out[n++]=*last++;}
    out[n]=0;
}

U32 API rea_fixture_eval(U32 a,U32 b) {
    rea_fixture_cell=a<7 ? 3*a-b : 3*a+b;
    return rea_fixture_cell;
}

U32 API rea_fixture_io(void) {
    U32 n,disposition,type,actual=0x12345678,got=0,size=4,exit;
    H key,library;
    H handle=CreateFileA(file,0xC0000000,0,0,1,0x80,0);
    if(handle==(H)-1)fail(10);
    if(!WriteFile(handle,bytes,8,&n,0)||n!=8)fail(11);
    if(SetFilePointer(handle,0,0,0)!=0)fail(12);
    if(!ReadFile(handle,readback,8,&n,0)||n!=8)fail(13);
    for(n=0;n<8;n++)if(readback[n]!=bytes[n])fail(14);
    if(!CloseHandle(handle))fail(15);
    H hkcu=(H)(long long)-2147483647;
    if(RegCreateKeyExA(hkcu,registry,0,0,0,0x2001f,0,&key,&disposition)||disposition!=1)fail(20);
    if(RegSetValueExA(key,"Marker",0,4,&actual,4))fail(21);
    if(RegQueryValueExA(key,"Marker",0,&type,&got,&size)||type!=4||size!=4||got!=actual)fail(22);
    if(RegDeleteValueA(key,"Marker")||RegCloseKey(key)||RegDeleteKeyA(hkcu,registry))fail(23);
    library=LoadLibraryExA(dll,0,0x1100);
    if(!library)fail(30);
    U32 (API *witness)(void)=(void*)GetProcAddress(library,"rea_witness");
    if(!witness||witness()!=actual)fail(31);
    if(!FreeLibrary(library))fail(32);
    if(!GetModuleFileNameA(0,self,sizeof(self)))fail(40);
    startup.cb=sizeof(startup);
    if(!SetEnvironmentVariableA("REA_W5C_CHILD","1"))fail(41);
    if(!CreateProcessA(self,0,0,0,0,0x08000000,0,root,&startup,&child))fail(42);
    if(!SetEnvironmentVariableA("REA_W5C_CHILD",0))fail(43);
    if(WaitForSingleObject(child.process,5000)!=0||!GetExitCodeProcess(child.process,&exit)||exit!=7)fail(44);
    if(!CloseHandle(child.thread)||!CloseHandle(child.process))fail(45);
    return 0x7f; /* Oracle bitmask is internal; stdout remains P/Q math protocol. */
}

void API rea_fixture_entry(void) {
    U32 count,n,ready=0x52454144,result; char command;
    if(GetEnvironmentVariableA("REA_W5C_CHILD",child_mode,sizeof(child_mode))==1 && child_mode[0]=='1') {
        Sleep(1000);ExitProcess(7);
    }
    n=GetEnvironmentVariableA("REA_W5C_ROOT",root,sizeof(root));
    if(!n||n>=sizeof(root))fail(1);
    if(GetEnvironmentVariableA("REA_W5C_ID",id,sizeof(id))!=64)fail(2);
    for(n=0;n<64;n++)if(!((id[n]>='0'&&id[n]<='9')||(id[n]>='a'&&id[n]<='f')))fail(3);
    path(file,root,"\\witness.dat",sizeof(file));path(dll,root,"\\witness.dll",sizeof(dll));
    path(registry,"Software\\REA-W5C\\",id,sizeof(registry));
    if(!WriteFile(GetStdHandle((U32)-11),&ready,4,&n,0)||n!=4)fail(4);
    for(count=0;count<3;count++) {
        if(!ReadFile(GetStdHandle((U32)-10),&command,1,&n,0)||n!=1||command!='P')fail(5);
        result=rea_fixture_eval(inputs[count][0],inputs[count][1]);
        if(!count && rea_fixture_io()!=0x7f)fail(6);
        if(!WriteFile(GetStdHandle((U32)-11),&result,4,&n,0)||n!=4)fail(7);
    }
    if(!ReadFile(GetStdHandle((U32)-10),&command,1,&n,0)||n!=1||command!='Q')fail(8);
    ExitProcess(0);
}
