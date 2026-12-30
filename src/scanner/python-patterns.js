// What suspicious Python code looks like. python-rules.js decides what each match means.

// exec, eval and the longer ways to call them: __import__('builtins').exec(...), getattr(builtins, 'exec')(...)
const RUN = String.raw`(?:(?<![\w.])(?:exec|eval)|\b(?:builtins|__builtins__|__import__\(\s*['"]builtins['"]\s*\))\s*(?:\.\s*(?:exec|eval)|\.__dict__\s*\[[^\]\n]{1,60}\])|getattr\(\s*(?:builtins|__builtins__|__import__\([^)\n]{1,40}\))\s*,[^)\n]{1,60}\))\s*\(`;
const UNPACK = String.raw`(?:b64decode|b32decode|b85decode|a85decode|b16decode|decodebytes|decompress|marshal\s*\.\s*loads|\.\s*loads\(\s*b['"]|unhexlify|fromhex|\.decrypt|codecs\s*\.\s*decode|\[::\s*-\s*1\s*\])`;
export const DECODE_RUN = new RegExp(String.raw`${RUN}[^\n]{0,300}?${UNPACK}`);
export const RUNS_TEXT = new RegExp(`${RUN}\\s*(?!['"]|compile\\(\\s*(?:open|f|code|source|read)|open\\()[\\w(]`);
export const RUNS_ANYTHING = new RegExp(`${RUN}|\\b__import__\\s*\\(|\\bcompile\\s*\\(|\\bmarshal\\b`);
export const UNPACKS = /\b(?:b64decode|b32decode|b85decode|a85decode|zlib\.decompress|lzma\.decompress|marshal\.loads|unhexlify|bytes\.fromhex|Fernet\s*\()/;
export const FETCH_RUN = new RegExp(String.raw`${RUN}[^\n]{0,200}?\b(?:requests|urllib\w*|httpx|urlopen|http)\b[^\n]{0,200}?(?:\.text|\.content|\.read\(\)|\.decode\()`);

export const NETWORK = /\b(?:requests|httpx|aiohttp|urllib[23]?|http\.client|socket|ftplib|smtplib|paramiko|websockets?)\b\s*(?:\.\s*\w|import\b|$)|\bimport\s+(?:requests|httpx|aiohttp|urllib|socket|smtplib|http\.client)\b|\burlopen\s*\(|\b(?:curl|wget)\s+(?:-|https?:)/m;
export const SENDS = /\b(?:requests|httpx|session|client|r|http)\s*\.\s*(?:post|put)\s*\(|\burlopen\s*\(|\burlretrieve\s*\(|\b(?:requests|httpx)\s*\.\s*(?:get|request)\s*\(|\.\s*(?:sendall|sendto|storbinary|sendmail|send_message)\s*\(|\bHTTPS?Connection\s*\(|\bcreate_connection\s*\(|\bgethostbyname\s*\(|\bgetaddrinfo\s*\(|\bDiscordWebhook\s*\(|\b(?:curl|wget)\s+(?:-|https?:)/;
export const PROCESS = /\bsubprocess\s*\.\s*\w+\s*\(|\bos\s*\.\s*(?:system|popen|startfile|exec[lv]\w{0,2}|spawn\w+)\s*\(|\b(?:Popen|check_output|check_call)\s*\(|\bctypes\b[^\n]{0,40}\bwindll\b/;

// Details of the machine and its user.
export const MACHINE = /\bgetpass\s*\.\s*getuser\s*\(|\bgetuser\s*\(|\b(?:socket\s*\.\s*)?gethostname\s*\(|\bplatform\s*\.\s*(?:node|uname|platform|system|release)\s*\(|\bos\s*\.\s*(?:getlogin|uname|getcwd)\s*\(|\buuid\s*\.\s*getnode\s*\(|\bgethostbyname\s*\(|\bgetfqdn\s*\(|\bwhoami\b|\bpath\s*\.\s*expanduser\(\s*['"]~['"]|['"](?:USERNAME|USER|LOGNAME|COMPUTERNAME|HOSTNAME)['"]|api\.ipify\.org|ipinfo\.io|ip-api\.com|ifconfig\.me|icanhazip/g;
export const ENV_DUMP = /\bdict\(\s*os\.environ\b|\bos\.environ\.(?:copy|items)\s*\(\s*\)|json\s*=\s*(?:dict\()?os\.environ|\bstr\(\s*os\.environ|dumps\(\s*(?:dict\(\s*)?os\.environ|urlencode\(\s*(?:dict\(\s*)?os\.environ|\*\*os\.environ|\bfor\s+\w+(?:\s*,\s*\w+)?\s+in\s+(?:list\()?os\.environ(?:\.(?:items|keys)\(\))?\s*\)?\s*[:\]})]/;

// Browser passwords, chat accounts and crypto wallets.
export const LOOT = /\bLogin Data\b|\bCryptUnprotectData\b|['"\\/]Local State\b|Local Storage[\\/]{1,2}leveldb|\bwebappsstore\.sqlite|cookies\.sqlite|\bkey4\.db\b|\blogins\.json\b|\bWeb Data['"]|[\\/]Exodus\b|exodus\.wallet|\bwallet\.dat\b|[\\/]Electrum[\\/]|Ethereum[\\/]{1,2}keystore|[\\/]atomic[\\/]Local|\bnkbihfbeogaeaoehlefnkodbefgpgknn\b|\\\[\\w-\\\]\{24|\[\\w-\]\{24|mfa\\\.\[|dQw4w9WgXcQ:|discord(?:canary|ptb)?[\\/]{1,2}Local Storage|\bbrowser_cookie3\b|['"]\.(?:ssh|aws|gnupg)['"]\s*\)?\s*\.\s*(?:iterdir|glob|rglob)|listdir\([^)\n]{0,80}\.(?:ssh|aws|gnupg)|\btdata\b[^\n]{0,60}telegram|telegram[^\n]{0,60}\btdata\b/i;
// Addresses made to show that a request arrived, each with its own long name.
export const TEST_SERVER = /[\w-]{8,}\.(?:oast(?:ify)?\.\w+|burpcollaborator\.net|interact\.sh|dnslog\.cn|ceye\.io|pipedream\.net|requestcatcher\.com|ngrok[\w-]*\.\w+)|webhook\.site\/\w{6}/i;
export const KEYLOG = /\bpynput\b|\bkeyboard\s*\.\s*(?:on_press|on_release|hook|record)\s*\(|\bGetAsyncKeyState\b|\bSetWindowsHookEx/;
export const SCREEN = /\bImageGrab\s*\.\s*grab|\bpyautogui\s*\.\s*screenshot|\bmss\s*\(\s*\)|\bVideoCapture\s*\(\s*0/;
export const CLIP_SWAP = /\bpyperclip\b|\bclipboard\s*\.\s*(?:copy|paste)|win32clipboard|OpenClipboard/;
export const WALLET_SHAPE = /\[13\]\[[a-zA-Z0-9-]{4,}\]|0x\[a-fA-F0-9\]\{40\}|\bbc1\b|\(bc1\|/;

export const HIDDEN_SHELL = /powershell[^\n]{0,120}-(?:e|ec|enc|encodedcommand)\s+['"]?[A-Za-z0-9+/=]{40,}|powershell[^\n]{0,80}-w(?:indowstyle)?\s+hidden|\bmshta\s+(?:https?|vbscript|javascript):|\bbitsadmin\b[^\n]{0,60}\/transfer|\bcertutil\b[^\n]{0,60}-urlcache/i;
export const PROGRAM_URL = /https?:\/\/[^\s'"]{1,300}\.(?:exe|scr|bat|cmd|ps1|vbs|msi|dll|elf|apk|sh)\b/i;
export const PROGRAM_FILE = /['"\\/][\w.-]{1,60}\.(?:exe|scr|vbs|pif|msi)['"]/i;
export const PIPE_SHELL = /\b(?:curl|wget)\b[^\n|;&]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bi(?:wr|rm|ex)\b[^\n|]{0,200}\|\s*iex\b|\biex\s*\(+\s*(?:iwr|irm|new-object)/i;
export const REVERSE_SHELL = /\/dev\/tcp\/|\bdup2\s*\(\s*\w+\.fileno\(\)|\bnc(?:at)?\s+(?:-\w+\s+){0,8}-e\b|\bpty\s*\.\s*spawn\s*\(/;
// Runs what a server sends: a socket or web answer that ends up in a shell.
export const RUN_REPLY = /\.recv\s*\(\s*\d+[\s\S]{0,600}\b(?:subprocess\s*\.\s*\w+|os\s*\.\s*(?:system|popen)|Popen|check_output)\s*\(/;
export const PERSIST = /CurrentVersion\\{1,2}Run\b|schtasks\b[^\n]{0,20}\/create|Start Menu\\{1,2}Programs\\{1,2}Startup|Library\/LaunchAgents|\/etc\/cron|crontab\s+-|\/etc\/systemd\/system|\.config\/systemd\/user|\.config\/autostart|>>\s*~?[^\s'"]{0,60}\.(?:bashrc|zshrc|profile)\b/i;
export const OWN_NAMES = /\b(?:_{1,2}[0O_oIl1]{6,}|[Il1]{10,}|[O0]{10,}|_0x[0-9a-f]{4,})\b/g; // l1Il1I1, O0OO0O, ___O_o
export const PACKERS = /\b__pyarmor(?:_\w+)?__\b|\bpyarmor_runtime\b|#\s*(?:Obfuscated with|Encoded by|Encrypted by|Compiled by)\b(?! using)|\bHyperion\b[^\n]{0,60}\bobf|\bBlankOBF\b|\bpy-?fuscat|\bwopvEaTEcopFEavc\b/i;
/** Words that only show once their letters are put together: '\x65\x78\x65\x63', chr(101)+chr(120), getattr(__import__('o'+'s'), ...) */
export const HIDDEN_WORDS = /(?<!\\x[0-9a-f]{2})(?:\\x[0-9a-f]{2}){12,2000}[^\n]{0,200}(?:exec|eval|__import__)|(?:exec|eval|__import__|getattr)\s*\([^\n]{0,60}(?:\\x[0-9a-f]{2}){4,}|(?:\bchr\(\s*\d+\s*\)\s*\+\s*){8}|(?:exec|eval)\s*\(\s*(?:bytes|bytearray|''\.join|"".join)\s*\(\s*(?:\[|map\s*\(\s*chr|chr\()|__import__\(\s*['"]\w{1,8}['"]\s*\+\s*['"]|getattr\(\s*__import__\([^)\n]{1,60}\)\s*,\s*[^)\n]{0,20}(?:decode|\+|\[::)/i;
export const PIP_IN_CODE = /(?:\bpip3?['"]?\s*,\s*['"]install|\bpip3?\s+install\s+[\w-]|\bpip\s*\.\s*main\s*\(|pipmain\s*\()/;
export const BACKGROUND = /creationflags\s*=\s*(?:subprocess\s*\.\s*)?(?:CREATE_NO_WINDOW|0x0?8000000|DETACHED_PROCESS)|\bstart_new_session\s*=\s*True|\bpythonw(?:\.exe)?\b|\bnohup\b/;
export const RAW_IP = /(?:https?|wss?|tcp):\/\/(?!(?:127|10|0|192\.168|172\.(?:1[6-9]|2\d|3[01])|169\.254|255|1\.1\.1\.1|8\.8\.|1\.2\.3\.4)\b)(?:\d{1,3}\.){3}\d{1,3}\b/;
/** The setup script has steps of its own, which run during the install. */
export const OWN_INSTALL = /\bcmdclass\s*[=\[]|\(\s*(?:install|develop|egg_info|build_py|sdist|_install)\s*\)\s*:/;
export const NUMBER_LIST = /(?:\b\d{1,3}\s*,\s*){60}/;
export const TEST_FILE = /(?:^|\/)(?:tests?|testing|examples?|docs?|benchmarks?|samples?)\/|(?:^|\/)(?:test_[^/]*|[^/]*_test|conftest)\.py$/i;

// Tricks that ordinary code has no use for. Each is enough on its own to have a person look.
const HOME = String.raw`(?:os\.path\.expanduser\(\s*['"]~/?['"]\s*\)|Path\.home\(\)|os\.environ\[['"]HOME['"]\])`;
const FETCHED = String.raw`(?:requests|httpx)\.(?:get|post)\([^\n]{1,200}?\)\s*\.(?:text|content)|urlopen\([^\n]{1,200}?\)\s*\.read\(`;
export const TRICKS = [
  ['remote-code', new RegExp(String.raw`(?:\bcompile|\bpickle\.loads|\bmarshal\.loads|\bdill\.loads)\s*\(\s*(?:\w+\.)*(?:${FETCHED})`), 'downloads code and runs it'],
  ['code-injection', /\b(?:VirtualAlloc(?:Ex)?|WriteProcessMemory|RtlMoveMemory)\b[\s\S]{0,1500}\b(?:Create(?:Remote)?Thread(?:Ex)?|QueueUserAPC|EnumSystemLocales\w*|CFUNCTYPE)\b/, 'puts raw machine code into memory and runs it'],
  ['wipe', new RegExp(String.raw`\brmtree\s*\(\s*${HOME}\s*[,)]`), 'deletes your home folder'],
  ['dns-send', /\bgethostbyname\s*\([^\n]{0,80}(?:\.hex\(\)|hexlify|b32encode|b64encode)[^\n]{0,80}\+\s*f?['"]\./, 'hides data in the names it looks up'],
  ['persistence', /\bopen\s*\([^\n]{0,120}authorized_keys['"][^\n]{0,20}['"][aw]/, 'adds a key that lets someone else sign in to this machine'],
];
/** pip told to use another registry. */
export const PIP_ELSEWHERE = /\bpip3?\b[^\n]{0,120}--(?:extra-)?index-url\b[^\n]{0,12}https?:\/\/(?!pypi\.org|test\.pypi\.org|download\.pytorch\.org)/;
