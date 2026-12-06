/* vim: set noet ts=4 sw=4 sts=4 ft=cpp:
 *
 * Created by Darkwire Software.
 *
 * This example server file is available unlicensed; the MIT license of liblacewing/Lacewing Relay does not apply to this file.
 *
 * This file is used as a template to make OS-specific code. Several preprocessor-level things are parsed and removed here.
 * You should not modify this template unless you are writing code for all platforms.
*/

// Includes OS-specific headers
#ifdef _WIN32
#include "WindowsConsole.hpp"
#else // !_WIN32
#include "LinuxConsole.hpp"
#endif // _WIN32

// Includes all global variables and headers that both Windows wchar_t and non-Windows char use.
#include "GenericConsole.hpp"

// Reprints the time and statistics line. Called by lineEnd() and when stats timer ticks.
static void ReprintStatisticsLine()
{
	// We don't maintain a stats line if we're not writing to a console.
	// We also should not print if the server is pre-startup or currently shutting down.
	if (!isConsoleOutput || lastTimeAndStats.empty())
		return;

	std::cout << gray << lastTimeAndStats << std::flush;
}

// Pads the last output line and inserts newline, appending either just time prefix to next line,
// or reprinting whole statistics line
// @param reprintStatsLine if true, prints the statistics line again; if false, prints time only,
//						   expecting another line written immediately by caller
template <class _Elem, class _Traits>
static std::basic_ostream<_Elem, _Traits> & operator << (std::basic_ostream<_Elem, _Traits>& str, const lineEndProp & wrp)
{
	// If we're not outputting to console, we don't want to pad or recolor, just output time
	if (!isConsoleOutput)
	{
		std::cout << '\n';
		if (!wrp.reprintStatsLine)
			std::cout << timeBuffer;
		return str;
	}

#if lw_utf8_console
	// Erase current line to end, then move to next line
	std::cout << "\x1b[0K\n"sv;
#else // !lw_utf8_console
	CONSOLE_SCREEN_BUFFER_INFO csbi = {};
	if (GetConsoleScreenBufferInfo(hStdOut, &csbi))
	{
		// If we wrote a line that's shorter than last statistics line, we clear whatever wasn't overwritten
		// from end of last wrote line (cursor x) to end of console via padding an empty string.
		const int charsToFill = csbi.dwSize.X - csbi.dwCursorPosition.X;
		assert(charsToFill >= 0);
		std::cout << std::setw((std::streamsize)charsToFill) << ""sv << std::setw(0);
	}
	std::cout << '\n';
#endif // lw_utf8_console

	if (wrp.reprintStatsLine)
		ReprintStatisticsLine();
	else // prepare for another line
		std::cout << timeBuffer;
	return str;
}

// Checks if a port text input by a user is valid or re-used elsewhere.
static void CheckPort(const lw_char * portStr, lw_ui16 * writeTo, std::function<void()> errInv)
{
	const std::uint32_t portNum = static_cast<std::uint32_t>(std::strtoul(portStr, nullptr, 10));

	// Check port is in valid range. Port 843 is used for Flash policy.
	if (portNum == 843 || portNum == 0 || portNum > std::numeric_limits<lw_ui16>::max())
	{
		std::cout << red;
		errInv();
		std::cout << " had invalid port number "sv << portStr << '.' << lineEnd();
		return;
	}
	*writeTo = (lw_ui16)portNum;

	// Check port does not match others
	if ((writeTo != &mainPort && *writeTo == mainPort) ||
		(writeTo != &websocketNonSecurePort && *writeTo == websocketNonSecurePort) ||
		(writeTo != &websocketSecurePort && *writeTo == websocketSecurePort))
	{
		errInv();
		std::cout << " port number "sv << portStr << " was reused in several ports."sv << lineEnd();
	}
}
static lw_string GetConsoleLine(bool password = false)
{
	assert(isConsoleOutput);

	// Due to outputting to file, running under debugger, or other reasons, we don't prompt user
	if (!requestUserInput)
	{
#ifdef _DEBUG
		std::cout << "(prompting disabled)\n"sv;
#endif
		return lw_string();
	}

	// Set console color for user's response text
	std::cout << userresponsecolor;

	// Turn off echo of input to output
#ifdef _WIN32
	DWORD conMode;
	CONSOLE_SCREEN_BUFFER_INFO csbi;
	GetConsoleScreenBufferInfo(hStdOut, &csbi);
	if (password &&
		(!GetConsoleMode(hStdOut, &conMode) || !SetConsoleMode(hStdOut, conMode & ~ENABLE_ECHO_INPUT)))
	{
		std::abort();
	}
#else // !_WIN32
	std::cout << "\033 7"sv;
	termios oldt, newt;
	if (password)
	{
		tcgetattr(STDIN_FILENO, &oldt);
		newt = oldt;
		newt.c_lflag &= ~ECHO;
		tcsetattr(STDIN_FILENO, TCSANOW, &newt);
	}
#endif // _WIN32

	lw_string consoleInputLine;
	std::getline(std::cin, consoleInputLine);

	// User aborted reading input e.g. Ctrl-C
	if (shutdowned || std::cin.fail())
		return lw_string();

	// restore cursor pos to previous line if no input to show
	if (consoleInputLine.empty())
#ifdef _WIN32
		SetConsoleCursorPosition(hStdOut, csbi.dwCursorPosition);
#else // !_WIN32
		std::cout << "\033 8"sv;
#endif // _WIN32

	// restore echo and generate random asterisk for password
	if (password)
	{
#ifdef _WIN32
		SetConsoleMode(hStdOut, conMode);
		SetConsoleCursorPosition(hStdOut, csbi.dwCursorPosition);
#else // !_WIN32
		tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
#endif // _WIN32
		std::cout << lw_string(consoleInputLine.empty() ? 10 + (rand() % 20) : consoleInputLine.size(), TXT('*')) << '\n';
	}
	else if (consoleInputLine.empty())
		std::cout << "(empty input)\n"sv;
	return consoleInputLine;
}
// Looks for matching default TLS cert files and uses the first to match
static void GuessCertPath()
{
	if (!wsFullChainPath.empty())
		return;

	// Search app directory for matching files
#ifdef _WIN32
	// Windows: PFX file that should have both private and public key
	if (lw_file_exists("./tlscert.pfx"))
	{
		wsPrivKeyPath = wsFullChainPath = "./tlscert.pfx"s;
		std::cout << green << "Auto-set cert file to tlscert.pfx from current directory."sv << lineEnd();
		return;
	}
#endif // _WIN32
	if (lw_file_exists("./fullchain.pem") && lw_file_exists("./privkey.pem"))
	{
		wsPrivKeyPath = "./privkey.pem"s;
		wsFullChainPath = "./fullchain.pem"s;
		std::cout << green << "Auto-set cert files to privkey.pem and fullchain.pem from current directory."sv << lineEnd();
		return;
	}
	// Not found at all - if websocket insecure was on, they probably want a secure cert
	if (websocketNonSecurePort)
	{
		std::cout << yellow << "Couldn't auto-find TLS certficate files - expecting "sv;
#ifdef _WIN32
		std::cout << "either \"tlscert.pfx\" OR "sv;
#endif // _WIN32
		std::cout << "\"fullchain.pem\" and \"privkey.pem\" in app folder."sv << lineEnd();
	}
}
static bool GetPortFromInput(const lw_string_view req, lw_ui16 * writeTo, bool requireCert, lw_ui16 defaultVal)
{
	// Assume defaults will be fine if not prompting for settings
	if (!requestUserInput && !requireCert)
	{
		*writeTo = defaultVal;
		return true;
	}

	// User already aborted reading input
	if (shutdowned || (requestUserInput && std::cin.fail()))
		return false;

	lw_string consoleInputLine;
	if (requestUserInput && !requireCert)
		std::cout << userpromptcolor << "Enter a "sv << req << " port (leave empty for default " << defaultVal << "):\n"sv;
	// else cert is required for this port: guess cert
	else
	{
		GuessCertPath();

		if (!requestUserInput)
		{
			*writeTo = defaultVal;
			return true;
		}
		std::cout << userpromptcolor << "Enter a "sv << req << " port (leave empty for default "sv << defaultVal <<
			", or pass 0 to disable secure websocket):\n"sv;
	}
	consoleInputLine = GetConsoleLine();

	bool good = true;
	if (consoleInputLine.empty())
	{
		// User pressed Ctrl-C during input
		if (shutdowned || std::cin.fail())
			return false;

		*writeTo = defaultVal;
	}
	else
	{
		CheckPort(consoleInputLine.c_str(), writeTo, [&]() {
			std::cout << "Invalid input: "sv << req;
			good = false;
		});
	}
	// Cert is required for this port, and we don't have cmdline arg
	if (good && requireCert && *writeTo != 0)
	{
		if (wsFullChainPath.empty())
		{
			std::cout << userpromptcolor << "Enter a path to TLS certificate file (combined PFX or full chain PEM), or leave empty to disable websocket secure hosting:\n"sv;
			consoleInputLine = GetConsoleLine();
			if (consoleInputLine.empty())
			{
				std::cout << green << "Left empty. Will continue webserver with just insecure websocket."sv << lineEnd();
				websocketSecurePort = 0;
				return true;
			}
			wsFullChainPath = lw_u8(consoleInputLine);
		}
		if (wsPrivKeyPath.empty())
		{
			std::cout << userpromptcolor << "Enter a path to SSL priv key certificate file (PFX or PEM), or leave empty if part of chain file:\n"sv;
			consoleInputLine = GetConsoleLine();
			wsPrivKeyPath = consoleInputLine.empty() ? wsFullChainPath : lw_u8(consoleInputLine);
		}

		if (wsPassPhrase.empty())
		{
			std::cout << userpromptcolor << "Enter a password to the certificate file(s), or leave empty if none:\n"sv;
			consoleInputLine = GetConsoleLine(true);
			wsPassPhrase = lw_u8(consoleInputLine);
		}
	}

	return good;
}

// Converts time_t to full date-time representation based on local date format
lw_string fulltimetostring(std::time_t timepoint)
{
	lw_string buffer(100, TXT('\0'));
	std::tm timeinfo = { 0 };
#ifdef _WIN32
	if (!localtime_s(&timeinfo, &timepoint))
		std::_tcsftime(buffer.data(), buffer.size(), TXT("%I:%M:%S%p %x"), &timeinfo);
#else // !_WIN32
	if (localtime_r(&timepoint, &timeinfo))
		std::strftime(buffer.data(), buffer.size(), TXT("%I:%M:%S%p %x"), &timeinfo);
#endif // _WIN32
	buffer.resize(buffer.find(TXT('\0')));
	return buffer;
}

/** Prints total statistics, mid-app or at end of app.
 * @param endOfApp If true, program is at end; current time is referred to as end time.
 * @remarks Does not print user list, ban list, IP list. Those are only accessible via admin commands.
 *			If such a thing is widely needed, the console app needs to import ncurses or something so that it can
 *			have on-console subwindows.
*/
static void PrintTotalStatistics(const bool endOfApp)
{
	std::cout << green << std::setw(70) << std::setfill(TXT('=')) << ""sv << std::setw(0) << std::setfill(TXT(' ')) << lineEnd(false);
	if (endOfApp)
		std::cout << "Program completed. Total statistics:"sv << lineEnd(false);
	else
		std::cout << "Manual statistics request. Statistics since start of server:" << lineEnd(false);

	const std::time_t curTime = time(NULL);
	const std::uint64_t secondsUp = std::max<std::uint64_t>(1, (std::uint64_t)std::ceil(difftime(curTime, startTime)));
	// Division is floor by default
	const std::uint64_t hours = secondsUp / (60ULL * 60ULL), minutes = (secondsUp / 60ULL) % 60ULL, seconds = secondsUp % 60ULL;
	std::cout
		<< "     Start time: "sv << fulltimetostring(startTime) << ". "sv << lineEnd(false)
		<< (endOfApp ? "       End"sv : "   Current"sv) << " time: "sv << fulltimetostring(curTime) << ". "sv << lineEnd(false)
		<< "    Hosting for: "sv << hours << " hrs, "sv << minutes << " mins, "sv << seconds << " seconds ("sv << secondsUp << " seconds total)."sv << lineEnd(false)
		<< "   Max in 1 sec: "sv << serverstats.in.highestSec.bytes << " bytes in, "sv << serverstats.out.highestSec.bytes << " bytes out."sv << lineEnd(false)
		<< "                 "sv << serverstats.in.highestSec.msg << " msgs in, "sv << serverstats.out.highestSec.msg << " msgs out (may be diff seconds)."sv << lineEnd(false)
		<< "    Avg per sec: "sv << (serverstats.in.total.bytes / secondsUp) << " bytes in, "sv << (serverstats.out.total.bytes / secondsUp) << " bytes out."sv << lineEnd(false)
		<< "                 "sv << (serverstats.in.total.msg / secondsUp) << " msgs in, "sv << (serverstats.out.total.msg / secondsUp) << " msgs out."sv << lineEnd(false)
		<< "          Total: "sv << serverstats.in.total.bytes << " bytes in, "sv << serverstats.out.total.bytes << " bytes out."sv << lineEnd(false)
		<< "                 "sv << serverstats.in.total.msg << " msgs in, "sv << serverstats.out.total.msg << " msgs out."sv << lineEnd(false)
		<< "    Max clients: "sv << serverstats.maxClients << ", max channels: "sv << serverstats.maxChannels << '.' << lineEnd(false);
	if (!endOfApp)
		std::cout << "Current clients: "sv << globalserver->clientcount() << ", current channels: "sv << globalserver->channelcount() << '.' << lineEnd(false);
	std::cout
		<< std::setw(70) << std::setfill(TXT('=')) << ""sv << std::setw(0) << std::setfill(TXT(' ')) << lineEnd(!endOfApp);
}

/**
 * @brief Entry point for the program, where OS starts this program up
 * @param argc Number of entries in argv
 * @param argv Null-terminated arguments, the first usually the program's full path
 *			   Running "app.exe -thing val" will result in argc = 3, with argv being
 *			   [0] = "...app.exe", [1] = "-thing", [2] = "val"
 * @return 0 for success, -1 for error; usually negative is for errors, positive for info,
 *		   but by spec any non-zero is error.
 * @remarks Although OSes don't tend to react to error code, you can read it after app exit,
 *			e.g. in batch via %ERRORLEVEL%, bash via $?, and so on.
*/
int main(const int argcf, lw_char* argv[])
{
	const std::size_t argc = static_cast<std::size_t>(argcf);
	// If true, cmdline is set to require admin
	bool requireAdmin = false;

#ifdef _WIN32
#ifdef _DEBUG
	// Enable memory tracking (does nothing in Release)
	_CrtSetDbgFlag(_CRTDBG_ALLOC_MEM_DF | _CRTDBG_LEAK_CHECK_DF);

	// If running in debugger, clear the console window
	if (IsDebuggerPresent())
		system("cls");
#endif // _DEBUG

#if lw_utf8_console
	// UTF-8 console requires Windows 10, 1903+ (2019 March+), i.e. build number 18362+
	{
		OSVERSIONINFO osvi = {};
		osvi.dwOSVersionInfoSize = sizeof(OSVERSIONINFO);
		// Ignore warn/error about GetVersionEx deprecation; we use manifest to ensure 10+
#		ifdef _MSC_VER
#			pragma warning (suppress: 4996)
				GetVersionEx(&osvi);
#		else
			GetVersionEx(&osvi);
#		endif // _MSC_VER
		if (osvi.dwMajorVersion < 10 || (osvi.dwMajorVersion == 10 && osvi.dwBuildNumber < 18362))
		{
			std::cout << "UTF-8 Windows requires Windows 10, 1903 or later. Run the wide-char version of this program.\n"sv;
			return ENOTSUP;
		}
	}
#endif // lw_utf8_console

	// Handle closing nicely - Ctrl-C, Ctrl-Break, and pressing the X on console window.
	// Registering no handler will result in default behavior, which normally means OS will instantly terminate app.
	//
	// This is another entry point from OS -> program; OS will start up a thread in this app to call CloseHandler.
	// Note that returning from some handlers will lead OS to instantly terminate app anyway,
	// as some handlers are more for OS notifying a program to quit, rather than a user notification.
	if (!SetConsoleCtrlHandler(CloseHandler, TRUE))
	{
		std::cout << "Could not set console close handler, error "sv << GetLastError() << ".\n"sv;
		return ENOTSUP;
	}
#else // !_WIN32
	// GDB sometimes takes a while to link to stdout
#ifdef _DEBUG
	std::cout << std::flush;
	std::cerr << std::flush;
	std::this_thread::sleep_for(3s);
	std::cout << argv[0];
#endif

	// Handle user and OS interrupts.
	//
	// This is the other entry point from OS -> program. OS will pick a thread that has a handler
	// to call CloseHandler on. We only use one thread in this app.
	//
	// Registering no handler will result in default OS handling behavior, which may be
	// an instant app terminate, a terminate after dumping RAM to a file in a system folder,
	// or letting program continue as normal.
	// Synchronous fatal signals use their default disposition: returning from a handler
	// would retry the faulting instruction and prevent the event loop from exiting.
	//
	// All but SIGKILL and SIGSTOP can be intercepted.
	struct sigaction act = { };
	act.sa_handler = CloseHandler;
	sigemptyset(&act.sa_mask);
	const int handledSignals[] = {

		// SIGINT is a more "friendly" signal caused by Ctrl-C. It is also raised if your code hits a debugger-set breakpoint.
		SIGINT,

		// SIGQUIT is caused by Ctrl-\, which closes your app and dumps the running state,
		// basically requesting exit with a dump of all files your app is currently using.
		// Returning from handler is instant app close.
		SIGQUIT,

		// SIGABRT is caused by abort(), generally raised by internal CRT code for serious issues such as corrupt heap.
		// Returning from handler usually causes abort() to reset the handler to OS default and raise it again,
		// which causes instant app close.
		SIGABRT,

		// SIGFPE is floating-point exception, e.g. dividing by zero, float overflow, etc. It can be ignored,
		// although it leads the running code in undefined state, so we close down in response.
		// Returning from handler is instant app close.
		//sigaddset(&act.sa_mask, SIGFPE);

		// SIGPIPE is writing to a pipe that no longer exists.
		// Returning from handler is instant app close.
		SIGPIPE,

		// SIGTERM is when OS is requesting app to instantly close. It is "gentle" compared to SIGKILL,
		// which is not raised in processes and cannot be intercepted.
		// Returning from handler is instant app close.
		// On system shutdown, SIGTERM is sent; apps have usually 5s to close down before SIGKILL.
		SIGTERM,
		// The handler also handles terminal disconnection and continuation.
		SIGHUP,
		SIGCONT
	};
	struct sigaction previousSignalActions[sizeof(handledSignals) / sizeof(handledSignals[0])] = { };
	for (int signal : handledSignals)
		sigaddset(&act.sa_mask, signal);
#endif // _WIN32

#ifndef _DEBUG
	// We don't use C-style printf(), so desync C++ console output (std::cout) and C (printf, puts).
	// It's unclear whether std::cout or printf is faster; and some say std::cout is faster
	// only with a fast locale.
	// Since Bluewing currently requires C++17, for use of std::string_view and std::shared_ptr,
	// we'll stick to C++ console.
	std::ios_base::sync_with_stdio(false);
#endif // !_DEBUG

#ifdef _WIN32
	// For Unicode text format
#if lw_utf8_console
	if (!SetConsoleCP(CP_UTF8) || !SetConsoleOutputCP(CP_UTF8))
	{
		std::cout << "UTF-8 console not permitted. Run the wide-char version of this program.\n";
		return ENOTSUP;
	}
#else // !lw_utf8_console
	init_locale();
#endif // lw_utf8_console

	// Get access to console
	hStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
	hStdIn = GetStdHandle(STD_INPUT_HANDLE);

	// If running under debugger, we may not care to ask for settings
	if (IsDebuggerPresent())
		requestUserInput = requestUserInputUnderDebugger;
#endif // _WIN32

	// Update timeBuffer for startup output
	OnTimerTick(nullptr);

	// Get app directory that app is running from, by getting running app full path.
	// argv[0] may contain relative path, so it shouldn't be relied on.
	{
		lw_string filenameBuf;
#ifdef _WIN32
#ifdef _MSC_VER
		// MSVC provide a shortcut to get current running app path, but not all compilers have it.
		TCHAR* filePath = NULL;
		if (_get_tpgmptr(&filePath) == 0)
			filenameBuf = filePath;
#endif // _MSC_VER
		DWORD pathLen;
		// Fall back on manual lookup of EXE path
		if (filenameBuf.empty())
		{
			// We can't get path size via passing null, so we have to repeat with increasing buffer
			filenameBuf.resize(1024);
			while (true)
			{
				// Get full path of EXE, including EXE filename + ext.
				pathLen = GetModuleFileName(NULL, filenameBuf.data(), (DWORD)filenameBuf.size());
				if (pathLen == 0)
				{
					// Extend the buffer to next power of 2
					if (GetLastError() == ERROR_INSUFFICIENT_BUFFER)
					{
						filenameBuf.resize(filenameBuf.size() << 1);
						continue;
					}

					// Some other error, give up
					std::cout << red << "Looking up app directory failed. Error "sv << GetLastError() << '.' << lineEnd();
					goto cleanup;
				}
				// If success, trim to number of bytes actually written
				if (pathLen < filenameBuf.size())
				{
					// Null terminator is not guaranteed, remove if exists
					if (filenameBuf[pathLen - 1] == _T('\0'))
						--pathLen;
					filenameBuf.resize(pathLen);
					break;
				}
			} while (true);
		}

		// Both methods use whatever native used to run this app, so it may be DOS-style 8.3 path or a long path.
		// We'll convert it to a long path, which may be a no-op.
		pathLen = GetLongPathName(filenameBuf.data(), NULL, 0);
		if (pathLen == 0)
		{
			std::cout << red << "Looking up app directory failed. Error "sv << GetLastError() << '.' << lineEnd();
			goto cleanup;
		}
		filenameBuf.resize(pathLen);

		// Reusing same buffer for short and long path is explicitly allowed
		// Writing to std::string null terminator with another null is fine in C++17, undefined behavior earlier
		pathLen = GetLongPathName(filenameBuf.data(), filenameBuf.data(), (DWORD)filenameBuf.size());
		if (pathLen == 0)
		{
			std::cout << red << "Looking up app directory failed. Error "sv << GetLastError() << '.' << lineEnd();
			goto cleanup;
		}
		filenameBuf.resize(pathLen); // return if success does not include null terminator
#else // !_WIN32
		filenameBuf.resize(256);
		// Get full path of app, including filename + ext.
		for (ssize_t pathLen; true;)
		{
			pathLen = ::readlink("/proc/self/exe", filenameBuf.data(), filenameBuf.size());
			// Sometimes, the OS hasn't made the symlink yet, and returns nothing. Sleep until it's ready.
			if (pathLen == 0)
			{
				std::this_thread::sleep_for(50ms);
				continue;
			}
			if (pathLen == -1)
			{
				std::cout << "Looking up current app folder failed 2, error "sv << errno << ".\n"sv;
				return EINVAL;
			}
			// Enough written
			if ((size_t)pathLen < filenameBuf.size())
			{
				filenameBuf.resize(pathLen);
				break;
			}

			// Extend the buffer to next power of 2, try again
			filenameBuf.resize(filenameBuf.size() << 1);
		}
#endif // _WIN32

		// Trim to last slash.
		const std::size_t lastSlash = filenameBuf.find_last_of(TXT("\\/"sv));
		if (lastSlash == lw_string::npos)
		{
			std::cout << red << "Current app path \""sv << filenameBuf << "\" made no sense."sv << lineEnd();
			goto cleanup;
		}
		appFolder = filenameBuf.substr(0, lastSlash + 1);
	}

	// Parse passed args
	{
		bool bad = false;

		if (argc > 1)
		{
			const auto setport = [&](std::size_t argCIdxName, lw_ui16* writeTo) {
				if (argCIdxName + 1 >= argc)
				{
					std::cout << "Invalid cmdline: " << argv[argCIdxName] << " had no following value.\n"sv;
					return (bad = true);
				}

				CheckPort(argv[argCIdxName + 1], writeTo, [&]() {
					std::cout << "Invalid cmdline: "sv << argv[argCIdxName];
					bad = true;
					});
				return !bad;
			};
			const auto setpath = [&](std::size_t argCIdxName, std::string* writeTo) {
				if (argCIdxName + 1 >= argc)
				{
					std::cout << "Invalid cmdline: "sv << argv[argCIdxName] << " had no following value.\n"sv;
					return (bad = true);
				}

				// If flash policy path is specified, it must exist
#if lw_utf8_console
				if (!lw_file_exists(argv[argCIdxName + 1]))
#else // !lw_utf8_console
				if (!lw_file_exists(WideToUTF8(argv[argCIdxName + 1]).c_str()))
#endif // lw_utf8_console
				{
					std::cout << "Invalid cmdline: "sv << argv[argCIdxName] << " had invalid path \"" << argv[argCIdxName + 1] << "\".\n"sv;
					return (bad = true);
				}
				*writeTo = lw_u8(argv[argCIdxName + 1]);
				// PFX may hold both priv key and full chain, but should only be passed once, as priv key
				if (writeTo == &wsFullChainPath && lw_u8str_icmp(*writeTo, wsPrivKeyPath))
				{
					std::cout << "Invalid cmdline: \""sv << argv[argCIdxName] << "\" cert path \""sv
						<< argv[argCIdxName + 1] << "\" was reused for both fullchain and priv key. "
						"Only pass it for priv key if you're using a PFX with both.\n"sv;
					return (bad = true);
				}
				if (writeTo == &flashPolicyPath && (lw_u8str_icmp(*writeTo, wsFullChainPath) || lw_u8str_icmp(*writeTo, wsPrivKeyPath)))
				{
					std::cout << "Invalid cmdline: \""sv << argv[argCIdxName] << "\" policy path \""sv
						<< argv[argCIdxName + 1] << "\" was reused for a websocket cert path.\n"sv;
					return (bad = true);
				}

				return !bad;
			};
			// Assume the first argv[0] is app path, and skip it
			// otherwise read all arguments in key-value pairs, or as keys by themselves
			for (std::size_t i = 1; i < argc;)
			{
				// Skip past commandline - or / precursor
				if (argv[i][0] == TXT('/') || argv[i][0] == TXT('-'))
					++argv[i];

				// These only edit the same things
				if ((!strcasecmp(argv[i], TXT("mainPort")) && setport(i, &mainPort)) ||
					(!strcasecmp(argv[i], TXT("wsPort")) && setport(i, &websocketNonSecurePort)) ||
					(!strcasecmp(argv[i], TXT("wssPort")) && setport(i, &websocketSecurePort)) ||
					(!strcasecmp(argv[i], TXT("certFullChainPath")) && setpath(i, &wsFullChainPath)) ||
					(!strcasecmp(argv[i], TXT("certPrivKeyPath")) && setpath(i, &wsPrivKeyPath)))
				{
					i += 2;
					continue;
				}
				// Flash policy set: presumably we want flash enabled
				if (!strcasecmp(argv[i], TXT("flashPolicyPath")) && setpath(i, &flashPolicyPath))
				{
					if (flashEnabled)
						std::cout << "Warning: cmdline enableFlash does not need passing if you pass the flash policy path.\n"sv;
					flashEnabled = true;
					i += 2;
					continue;
				}
				// Flash is enabled: assume it is to be generated, or read from app directory
				if (!strcasecmp(argv[i], TXT("enableFlash")))
				{
					// They also passed flash policy, so complain
					if (!flashPolicyPath.empty())
						std::cout << "Warning: cmdline "sv << argv[i] << " does not need passing if you set the policy path.\n"sv;
					flashEnabled = true;
					++i;
					continue;
				}
				// If this is true, expects the server program to be run under admin privileges,
				// which is necessary for ICMP raw sockets (used for UDP error replies),
				// and for privileged hosting (hosting on a port number below 1024)
				if (!strcasecmp(argv[i], TXT("requireAdmin")))
				{
					requireAdmin = true;
					++i;
					continue;
				}
				// If this is true, turns off the statistics line and the title bar updates.
				// The ability to use cin for statistics, or send report messages, is still usable.
				if (!strcasecmp(argv[i], TXT("noRegularOutput")))
				{
					regularOutputEnabled = false;
					++i;
					continue;
				}
				// Sets the TLS certificate private password; note the server does not explicitly store
				// this securely, it depends on SChannel or OpenSSL's storage.
				if (!strcasecmp(argv[i], TXT("certPassPhrase")))
				{
					if (i + 1 >= argc)
					{
						std::cout << "Invalid cmdline: "sv << argv[i] << " had no following value.\n"sv;
						bad = true;
						break;
					}
					wsPassPhrase = lw_u8(argv[i + 1]);
					if (wsPassPhrase[0] == TXT('"'))
					{
						wsPassPhrase.erase(0);
						wsPassPhrase.erase(wsPassPhrase.cend());
					}
					i += 2;
					continue;
				}
				if (!strcasecmp(argv[i], TXT("welcomeMsg")))
				{
					if (i + 1 >= argc)
					{
						std::cout << "Invalid cmdline: "sv << argv[i] << " had no following value.\n"sv;
						bad = true;
						break;
					}
					welcomeMessage = lw_u8(argv[i + 1]);
					i += 2;
					continue;
				}
				if (!strcasecmp(argv[i], TXT("tcpClientUploadCap")) || !strcasecmp(argv[i], TXT("totalUploadCap")))
				{
					if (i + 1 >= argc)
					{
						std::cout << "Invalid cmdline: "sv << argv[i] << " had no following value.\n"sv;
						bad = true;
						break;
					}
					const std::uint32_t capBytes = static_cast<std::uint32_t>(std::strtoul(argv[i + 1], nullptr, 10));
					if (capBytes < 0)
					{
						std::cout << "Invalid cmdline: "sv << argv[i] << " had invalid value "sv << capBytes << " bytes.\n"sv;
						bad = true;
						break;
					}
					if (!strcasecmp(argv[i], "tcpClientUploadCap"))
						tcpClientUploadCap = (std::size_t)capBytes;
					else
						totalUploadCap = (std::size_t)capBytes;
					i += 2;
					continue;
				}
				// Give help
				if (!strcasecmp(argv[i], TXT("?")) || !strcasecmp(argv[i], TXT("help")))
				{
					std::cout << "==== " PROJECT_NAME " "sv;
#					ifdef _DEBUG
					std::cout << "debug"sv;
#					else // !_DEBUG
					std::cout << "release"sv;
#					endif // _DEBUG
					std::cout << " build "sv << lacewing::relayserver::buildnum << " cmdline options ====\n"
						"bluewing-cpp-server /welcomeMsg \"message\" /mainPort 6121\n"
						"  /enableFlash /flashPolicyPath \"path to xml\"\n"
						"  /wsPort 80 /wssPort 443 /certFullChainPath \"...full-chain.pem\" /certPrivKeyPath \"...privkey.pem\" /certPassPhrase \"password\"\n"
						"  /requireAdmin /noRegularOutput /tcpClientUploadCap bytespersec /totalUploadCap bytespersec\n"
						"\n"
						"Defaults if command-lines and passed, and nothing is specified:\n"
						"  Main port 6121. Flash and WebSocket not hosting.\n"
						"  To reply to invalid UDP with ICMP Unreachable, the server app must be running with admin permissions.\n"
						"  Cert chain will be loaded from fullchain.pem + privkey.pem files, or from tlscert.pfx, in current directory.\n"
						"    No password is expected, if none is provided by cmdline.\n"
						"  Flash will be disabled by default. If enabled, it will always host policy on port 843.\n"
						"    Specifying /enableFlash without /flashPolicyPath will generate a flash policy in current directory.\n"
						"  Admin will not be required.\n"
						"  Regular output is on, so a status line is maintained at end of console, and console colors/title set is used.\n"
						"  TCP caps will be unlimited for both single-client (tcpClientUploadCap) and all-client (totalUploadCap).\n"
						"  UDP cap is 4/5th of TCP cap, so that UDP will not be the cause of exceeding the client cap.\n"
						"  Welcome message will contain build number, and if upload caps are active, will warn about automatic bans.\n"
						"====\n"sv;
					bad = true;
					break;
				}

				if (bad)
					break;

				std::cout << "Invalid cmdline: "sv << argv[i] << " was not recognised.\n"sv;
				bad = true;
				break;
			}
		}

		if (bad)
			goto cleanup;
	}

	// Backup current console config for restoring
#ifdef _WIN32
	// GetConsoleMode fails if not console (e.g. redirected stdout to file)
	isConsoleOutput = regularOutputEnabled && GetConsoleMode(hStdOut, &conOrigOutputMode);
#else // !_WIN32
	// A TTY is a normal console; if this is false, not console output (e.g. redirected stdout to file)
	isConsoleOutput = regularOutputEnabled && isatty(fileno(stdout));
#endif // _WIN32

	if (isConsoleOutput)
	{
#ifdef _WIN32
		// Save the console details for restoring at end of app
		GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &conOrigInputMode);
		CONSOLE_SCREEN_BUFFER_INFO csbi;
		GetConsoleScreenBufferInfo(hStdOut, &csbi);
		conOrigTextAttributes = csbi.wAttributes;
		GetConsoleCursorInfo(hStdOut, &conOrigCursorInfo);

#if lw_utf8_console
		// Enable ANSI console commands - only supported on Windows consoles that also support UTF-8.
		// Allows coloring, cursor hiding, etc, in a cross-platform way.
		// For reading: https://learn.microsoft.com/en-us/windows/console/console-virtual-terminal-sequences
		if (!SetConsoleMode(hStdOut, conOrigOutputMode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | ENABLE_PROCESSED_OUTPUT))
		{
			isConsoleOutput = false;
			std::cout << "Error setting console mode: "sv << GetLastError() << '\n';
			goto cleanup;
		}
#endif // lw_utf8_console

		// Set console icon
		{
			// GetConsoleWindow() and undoc'd Kernel32 func SetConsoleIcon() doesn't work in Win 11,
			// presumably due to psuedoconsole.
			// GetForegroundWindow() will grab any app's foreground window, not just this one.
			consoleWin = GetActiveWindow();
			int width = GetSystemMetrics(SM_CXSMICON), height = GetSystemMetrics(SM_CYSMICON);
			conSmallIcon = (HICON)LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_ICON1), IMAGE_ICON,
				width, height, LR_LOADTRANSPARENT | LR_COLOR | LR_COPYFROMRESOURCE);
			conOrigSmallIcon = (HICON)SendMessageW(consoleWin, WM_SETICON, ICON_SMALL, (LPARAM)conSmallIcon);
			width = GetSystemMetrics(SM_CXICON);
			height = GetSystemMetrics(SM_CYICON);
			conBigIcon = (HICON)LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_ICON1), IMAGE_ICON,
				width, height, LR_LOADTRANSPARENT | LR_COLOR | LR_COPYFROMRESOURCE);
			conOrigBigIcon = (HICON)SendMessageW(consoleWin, WM_SETICON, ICON_BIG, (LPARAM)conBigIcon);
		}
#else // !_WIN32
		// We restore origTerminalSettings if isConsoleOutput is true, so it must be valid.
		if (tcgetattr(STDIN_FILENO, &origTerminalSettings) != 0)
		{
			std::cout << red << "Failed to get terminal settings (error "sv << errno << "). Aborting server start."sv << lineEnd();
			return -1;
		}

		// Disable requesting user input if not a console input
		requestUserInput &= !isatty(fileno(stdin));
#endif // _WIN32

		// Same as outputting gray but without time buffer
#if lw_utf8_console
		std::cout << "\033[37m";
#else // !lw_utf8_console
		SetConsoleTextAttribute(hStdOut, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
#endif // lw_utf8_console
	}

	// Check for admin membership, required for ICMP raw sockets, which are used for UDP error replies
	// Blue Server does not *require* ICMP replies though; it will silently ignore bad UDP (e.g. from an unrecognised IP)
	{
#ifdef _WIN32
		BOOL isAdmin;
		SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
		PSID AdministratorsGroup;
		isAdmin = AllocateAndInitializeSid(&NtAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
			DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
			&AdministratorsGroup);
		if (isAdmin)
		{
			if (!CheckTokenMembership(NULL, AdministratorsGroup, &isAdmin))
				isAdmin = FALSE;
			FreeSid(AdministratorsGroup);
		}
		if (!isAdmin)
		{
			if (requireAdmin)
			{
				std::cout << red << "Server is set by command-line to require admin, and is not running as admin. Server start aborted.\n"sv;
				goto cleanup;
			}
			std::cout << red << "Warning: server is not running with admin privileges. Resetting UDP connections with ICMP will not be possible.\n"sv;
		}
#else // !_WIN32
		// Linux-based OSes also require net bind service permission if targeting ports below 1024.
		// You can enable both of these by running server under root user, or by adding the perm:
		// $ setcap 'cap_net_bind_service,cap_net_raw=+ep' /path/to/bluewing-cpp-server
		// Noteably, the websocket server ports are by default port 80 and 443, flash policy 843.
		// This perm check will assume admin permissions if it cannot check.
		bool isAdmin = true;
#ifdef HAVE_LIBCAP
		const cap_t current = cap_get_proc();
		if (current == NULL)
		{
			std::cout << red << "Warning: Failed to get process capabilities (error "sv << errno << "). Assuming raw socket + net bind capabilities are granted.\n"sv;
		}
		else
		{
			cap_flag_value_t on;
			if (cap_get_flag(current, CAP_NET_BIND_SERVICE, CAP_PERMITTED, &on) != 0) {
				std::cout << red << "Warning: Failed to check cap_net_bind_service value (error "sv << errno << "). Assuming it is granted.\n"sv;
			}
			else
				isAdmin = on == CAP_SET;
			if (cap_get_flag(current, CAP_NET_RAW, CAP_PERMITTED, &on) != 0) {
				std::cout << red << "Warning: Failed to check cap_net_raw capability (error "sv << errno << "). Assuming it is granted.\n"sv;
			}
			else
				isAdmin &= on == CAP_SET;
			cap_free(current);
		}
#else // !HAVE_LIBCAP
		std::cout << red << "Warning: Server was built without libcap support. Checking for raw socket/port bind privileges is not possible. Assuming they are granted.\n"sv;
#endif // HAVE_LIBCAP

		if (!isAdmin)
		{
			if (requireAdmin)
			{
				std::cout << red << "Server is set by command-line to require admin, and is not running as admin. Server start aborted.\n"sv;
				goto cleanup;
			}
			std::cout << red << "Warning: server is not running with admin privileges. Resetting UDP connections with ICMP will not be possible.\n"sv;
		}
#endif // _WIN32
	}

	// If console input, and no cmd args were passed at all, ask user for input
	if (argc <= 1 && requestUserInput)
	{
		if (!GetPortFromInput("main"sv, &mainPort, false, 6121) ||
			!GetPortFromInput("WebSocket insecure"sv, &websocketNonSecurePort, false, 80) ||
			!GetPortFromInput("WebSocket secure"sv, &websocketSecurePort, true, 443))
		{
			goto cleanup;
		}
		if (welcomeMessage.empty() && requestUserInput)
		{
			std::cout << userpromptcolor << "Enter a welcome message, or leave blank for the default message with server build:\n"sv;
			welcomeMessage = lw_u8(GetConsoleLine());
		}
	}
	else // Set defaults
	{
		if (!mainPort)
			mainPort = 6121;
		// Secure port passed but no cert: can we guess it? If not, hard fail
		if (websocketSecurePort && wsFullChainPath.empty())
		{
			GuessCertPath();
			if (wsFullChainPath.empty())
			{
				std::cout << red << "Server was passed secure port but no certificate paths.\n"sv;
				goto cleanup;
			}
		}
	}

	// Block some IPs by default
	//misbehavingIPList.emplace_back(MisbehavingIPEntry("127.0.0.1"sv, 4, "IP banned. Contact Phi on Clickteam Discord."sv, std::string_view(), std::string_view(), laceclock::now() + 24h));
	misbehavingIPList.emplace_back(MisbehavingIPEntry("176.59.131.111"sv, 4, "IP banned. Contact Phi on Clickteam Discord."sv, std::string_view(), std::string_view(), laceclock::now() + 240000h));

	// Stop echoing std::cin keypresses to std::cout display, and disable line buffering.
	// Line buffering is where std::cin will buffer until Enter, resulting in no key registering,
	// including in getch().
	// This is referred to on Linux as a "cooked" or "canonical" mode.
	// Disabling it causes any character to be put straight into std::cin, without buffering.
	// This allows various "is input pending" functions to work on single keypress.
	if (isConsoleOutput)
	{
#ifdef _WIN32
		if (SetConsoleMode(hStdIn, conOrigInputMode & ~(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT)) == FALSE)
		{
			std::cout << red << "Failed to set stdin to character mode (error "sv << GetLastError() << "). "
				"Server may not process console input keypresses."sv << lineEnd();
		}
#else // !_WIN32
		struct termios curTerminalSettings = origTerminalSettings;
		curTerminalSettings.c_lflag &= ~(ECHO | ICANON);

		// In Linux, Ctrl-Z results in SIGTSTP signal being raised.
		// It is an old design to allow single-task terminal to swap between multiple foreground programs,
		// by suspending with Ctrl-Z (raising SIGTSP), and resuming with fg command (raising SIGCONT).
		//
		// As Bluewing is a real-time server, that's a bad idea.
		// Having a SIGTSP signal handler won't stop the enclosing terminal from freezing the server
		// anyway, so we instead tell terminal to disable Ctrl-Z handling and treat Ctrl-Z as a
		// normal std::cin key, here.
		// Ctrl-\ results in SIGQUIT, which is intended for app dump of all live data + exit.
		// We prevent that as well.
		curTerminalSettings.c_cc[VSUSP] =
			curTerminalSettings.c_cc[VQUIT] = _POSIX_VDISABLE;

		// A success return may be only partial success. Confirm all were set as we wanted.
		if (tcsetattr(STDIN_FILENO, TCSANOW, &curTerminalSettings) != 0 ||
			tcgetattr(STDIN_FILENO, &curTerminalSettings) != 0 ||
			curTerminalSettings.c_cc[VSUSP] != _POSIX_VDISABLE ||
			curTerminalSettings.c_cc[VQUIT] != _POSIX_VDISABLE ||
			(curTerminalSettings.c_lflag & (ECHO | ICANON)) != 0)
		{
			std::cout << red << "Warning: Failed to set stdin terminal settings (error "sv << errno << "). "
				"Server may malfunction if user leaves terminal or a special keybind is used."sv << lineEnd();
		}
#endif // _WIN32
	}

	// User input is not echoed to output screen anymore, so we don't need cin and cout sync'd
	std::cin.tie(nullptr);

	globalpump = lacewing::eventpump_new();
#ifndef _WIN32
	// These signals rely on globalpump, so we init it here
	for (std::size_t i = 0; i < std::size(handledSignals); ++i)
	{
		if (sigaction(handledSignals[i], &act, &previousSignalActions[i]))
		{
			const int signalError = errno;
			for (; i > 0; --i)
				sigaction(handledSignals[i - 1], &previousSignalActions[i - 1], NULL);
			std::cout << red << "Could not set console close handler, error "sv << signalError << '.' << lineEnd();
			lacewing::eventpump_delete(globalpump);
			return ENOTSUP;
		}
	}
#endif // !_WIN32
	globalserver = new lacewing::relayserver(globalpump);
	globalmsgrecvcounttimer = lacewing::timer_new(globalpump, "global message receiving tick-over");

	// Update the current time in case host() errors, or try to connect before first tick
	OnTimerTick(globalmsgrecvcounttimer);

	if (!welcomeMessage.empty())
	{
		globalserver->setwelcomemessage(welcomeMessage);
		welcomeMessage.clear();
	}
	else
	{
		std::stringstream welcMsg;
#ifdef _DEBUG
		welcMsg << "This is a Bluewing Server build "sv << lacewing::relayserver::buildnum <<
			". Currently under debug testing. You may be disconnected randomly as server is restarted."sv;
#else // !_DEBUG
		if (tcpClientUploadCap)
		{
			welcMsg << "This is a Bluewing Server build "sv << lacewing::relayserver::buildnum <<
				". An upload cap is in place. Please pay attention to Sent server -> peer text messages on subchannels 0 and 1,"
				" or you may be banned."sv;
		}
		else
			welcMsg << "This is a Bluewing Server build "sv << lacewing::relayserver::buildnum << '.';
#endif // _DEBUG
		globalserver->setwelcomemessage(welcMsg.str());
	}

	// Initialise hooks
	globalserver->onconnect(OnConnectRequest);
	globalserver->ondisconnect(OnDisconnect);
	globalserver->onmessage_server(OnServerMessage);
	globalserver->onmessage_channel(OnChannelMessage);
	globalserver->onmessage_peer(OnPeerMessage);
	globalserver->onerror(OnError);
	globalmsgrecvcounttimer->on_tick(OnTimerTick);

	// Allow all letters, all numbers, all marks like accents, all punctuation, and char 32 i.e. space
	globalserver->setcodepointsallowedlist(lacewing::relayserver::codepointsallowlistindex::ClientNames, "L*,M*,N*,P*,32");
	globalserver->setcodepointsallowedlist(lacewing::relayserver::codepointsallowlistindex::ChannelNames, "L*,M*,N*,P*,32");
	// globalserver->setcodepointsallowedlist(lacewing::relayserver::codepointsallowlistindex::MessagesSentToClients, "L*,M*,N*,P*,32");

	// If you change this, make sure character 33 is excluded, as it is the ANSI console command starter
	globalserver->setcodepointsallowedlist(lacewing::relayserver::codepointsallowlistindex::MessagesSentToServer, "L*,M*,N*,P*,32");
	//globalserver->setinactivitytimer(36000000);

	UpdateTitle(0); // Update console title with 0 clients

	// We only expect flash policy not to exist, if flashPolicyPath was not set by user.
	if (flashEnabled && flashPolicyPath.empty())
	{
		GenerateFlashPolicy(mainPort);
		if (flashPolicyPath.empty())
			return 1;
	}

	// Host the thing
	std::cout << green << "Host started. Port "sv << mainPort << ", build "sv << globalserver->buildnum << ". "sv
		<< (flashEnabled ? "Flash policy hosting on TCP port 843"sv : "Flash not hosting"sv) << '.' << lineEnd();

	// For loading from Windows certificate store (certmgr.msc), use e.g. websocket->load_sys_cert("Root", "yourdomain.com", "LocalMachine")
	if (websocketSecurePort &&
		!globalserver->websocket->load_cert_file(wsFullChainPath.c_str(), wsPrivKeyPath.c_str(), wsPassPhrase.c_str()))
	{
		if (wsFullChainPath == wsPrivKeyPath)
		{
			std::cout << red << "Found but couldn't load TLS certificate file \""sv << u8_lw(wsFullChainPath)
				<< "\". Aborting server start."sv << lineEnd();
		}
		else
		{
			std::cout << red << "Found but couldn't load TLS certificate files \""sv << u8_lw(wsFullChainPath) << "\", \""sv
				<< u8_lw(wsPrivKeyPath) << "\". Aborting server start."sv << lineEnd();
		}
		goto cleanup;
	}

	if (websocketNonSecurePort || websocketSecurePort)
	{
		std::cout << green << "WebSocket hosting. Port "sv;
		if (websocketNonSecurePort)
			std::cout << websocketNonSecurePort << " (non-secure, ws://xx)"sv;
		if (websocketNonSecurePort && websocketSecurePort)
			std::cout << " and port "sv;
		if (websocketSecurePort)
			std::cout << websocketSecurePort << " (secure, wss://xx)"sv;
		std::cout << '.' << lineEnd(false);
	}

#ifndef _WIN32
	// Enable the user's preferred date-time and large number format, using "" locale,
	// instead of the "C" default.
	// This sets big numbers to have thousand separators in statistics, and so on.
	// We don't do it earlier as ports will be displayed wrong (e.g. as "6,121").
	std::cout.imbue(std::locale(std::string()));
#endif // !_WIN32
	lastTimeAndStatsSS.imbue(std::locale(std::string()));
	setlocale(LC_ALL, ""); // set user's locale for C functions like strftime

	ReprintStatisticsLine();

	startTime = time(NULL);
	globalserver->host(mainPort);

	if (!flashPolicyPath.empty())
		globalserver->flash->host(flashPolicyPath.c_str());

	if (websocketNonSecurePort || websocketSecurePort)
		globalserver->host_websocket(websocketNonSecurePort, websocketSecurePort);

	// Update messages received/sent line every 1 sec
	globalmsgrecvcounttimer->start(1000L);

	// Hide console cursor by default - otherwise the statistics line \r makes it flash at start of line (ugly)
	if (isConsoleOutput)
	{
#if lw_utf8_console
		std::cout << "\x1b[?25l"sv;
#else // !lw_utf8_console
		CONSOLE_CURSOR_INFO info{ 100, FALSE };
		SetConsoleCursorInfo(hStdOut, &info);
#endif // lw_utf8_console
#ifdef _WIN32

		// In case this is set to false due to running under debugger, enable it again
		if (!requestUserInput && !requestUserInputUnderDebugger)
			requestUserInput = true;
#endif // !_WIN32
	}

	// Start main event loop
	{
		lacewing::error error = nullptr;
#ifdef _DEBUG
		error = globalpump->start_eventloop();
#else // !_DEBUG
		try {
			error = globalpump->start_eventloop();
		}
		catch (...)
		{
			error = lacewing::error_new();
			error->add("Crash happened.");
		}
#endif // _DEBUG

		if (error)
			std::cout << red << "Error occurred in pump: "sv << error->tostring() << lineEnd();
	}
	// ==================================================================
	// Close down the server
	// ==================================================================
cleanup:
	shutdowned = true;
	lastTimeAndStats.clear();
	clientdata.clear(); // Free our client shared refs before we stop global server
	lacewing::timer_delete(globalmsgrecvcounttimer);
	const bool goodInit = globalserver != nullptr;
	if (goodInit)
	{
		globalserver->unhost();
		globalserver->flash->unhost();
		globalserver->unhost_websocket(true, true);
		delete globalserver;
	}

	if (globalpump)
	{
		// Shutting down objects can queue cleanup events, which may queue more when executed,
		// so start_eventloop can't be used again.
		for (lacewing::error result = globalpump->tick(10000); result || globalpump->in_use(); result = globalpump->tick(10000))
		{
			if (result != (lacewing::error)1)
			{
				std::cout << red << "Error while finishing pump shutdown: "sv
					<< result->tostring() << lineEnd();
				lacewing::error_delete(result);
				globalpump = nullptr; // not the best recovery
				break;
			}
			std::this_thread::yield();
		}
#ifndef _WIN32
		// Signals depend on globalpump
		for (std::size_t i = 0; i < std::size(handledSignals); ++i)
			sigaction(handledSignals[i], &previousSignalActions[i], NULL);
#endif // !_WIN32
		lacewing::eventpump_delete(globalpump);
	}

	// If we generated a flash policy, delete it
	if (!flashPolicyPath.empty() && deleteFlashPolicyAtEndOfApp)
	{
#ifdef _WIN32
		DeleteFile(u8_lw(flashPolicyPath).c_str());
#else // !_WIN32
		remove(flashPolicyPath.c_str());
#endif // _WIN32
	}

#ifdef _WIN32
	// Lacewing uses a sync inside lw_trace, which is singleton and never freed.
	// lw_trace() is a no-op if _lacewing_debug isn't defined.
	// To let garbage collector not see it as a leak:
#if defined(_CRTDBG_MAP_ALLOC) && defined(_lacewing_debug)
	lw_sync_delete(lw_trace_sync);
#endif // CRT + Debug
#endif // _WIN32

	// If we inited properly, show the end app stats
	if (goodInit)
		PrintTotalStatistics(true);

	// Restore input-output stream sync
	std::cin.tie(&std::cout);

	// Restore console config for next app
	// We only changed it if it was a console output anyway
	if (isConsoleOutput)
	{
		// User should press any key to exit - this allows users who run the server exe directly
		// to read the statistics or copy them out before close.
		// If not console output, then user is redirecting output to file and input is likely dead
		if (requestUserInput)
		{
			// Reset error flags to allow new input, and clear any random keypresses user did before now
			std::cin.clear();
			while (cinInputPending())
				std::cin.get();
			std::cout << std::flush;

#ifdef _WIN32
			// Count programs attached to this console. If 1, server was run directly, e.g. by double-clicking EXE.
			// If server was run indirectly, via cmd, it will be 2 (or if we made room, more)
			// and we don't need to pause at end of app.
			DWORD procIDs[2], maxCount = 2, result = GetConsoleProcessList((LPDWORD)procIDs, maxCount);
			if (result == 1)
				requestUserInput = false;
#endif // _WIN32
		}

		// Erase current line to end, then set console cursor visible
#if lw_utf8_console
		std::cout << "\x1b[0K\x1b[?25h"sv;
#else // !lw_utf8_console
		SetConsoleCursorInfo(hStdOut, &conOrigCursorInfo);
#endif // lw_utf8_console
		std::cout << '\r';

		// Read one character
		if (requestUserInput)
		{
			std::cout << gray << "Press any key to exit.\n"sv << std::flush;
			std::cin.get();
		}

#ifdef _WIN32
		// Restore console modes
		SetConsoleMode(hStdOut, conOrigOutputMode);
		SetConsoleMode(hStdIn, conOrigInputMode);
		SetConsoleTextAttribute(hStdOut, conOrigTextAttributes);
		SetConsoleCursorInfo(hStdOut, &conOrigCursorInfo);

		// Reset console icons
		SendMessage(consoleWin, WM_SETICON, ICON_SMALL, (LPARAM)conOrigSmallIcon);
		SendMessage(consoleWin, WM_SETICON, ICON_BIG, (LPARAM)conOrigBigIcon);
		DestroyIcon(conOrigSmallIcon);
		DestroyIcon(conOrigBigIcon);
#else // !_WIN32
		// Restore the default foreground color and terminal settings
		std::cout << "\x1b[39m"sv;
		tcsetattr(STDIN_FILENO, TCSANOW, &origTerminalSettings);
#endif // _WIN32
	}
	std::cout << std::flush;
	fflush(NULL);

	return !goodInit;
}

void UpdateTitle(std::size_t clientCount)
{
	// We can't set title if we don't have a console
	if (!isConsoleOutput)
		return;
	std::size_t channelCount = globalserver->channelcount();
	lw_char name[128];
#if lw_utf8_console
	sprintf(name, TXT("Bluewing C++ Server - %zu client%s connected in %zu channel%s"),
		clientCount, clientCount == 1 ? TXT("") : TXT("s"),
		channelCount, channelCount == 1 ? TXT("") : TXT("s"));
	std::cout << "\033]0;"sv << name << "\x1B\x5C"sv;
#else // !lw_utf8_console
	_stprintf_s(name, std::size(name), TXT("Bluewing C++ Server - %zu client%s connected in %zu channel%s"),
		clientCount, clientCount == 1 ? TXT("") : TXT("s"),
		channelCount, channelCount == 1 ? TXT("") : TXT("s"));
	SetConsoleTitle(name);
#endif // lw_utf8_console

	if (serverstats.maxClients < clientCount)
		serverstats.maxClients = clientCount;
	if (serverstats.maxChannels < channelCount)
		serverstats.maxChannels = channelCount;
}

static std::string darkwireIP;
static time_t lastDarkwireIPUpdate = 0;
// Trusted IPs can ask for statistics and unban any IP, and cannot be banned themselves
static bool IsIPTrusted(const std::string_view addr)
{
	// Forced onto an evil dynamic DNS; update every hour
	if (difftime(time(NULL), lastDarkwireIPUpdate) > 60.0 * 60.0)
	{
		auto addr = lacewing::address_new("nocloud.dark-wire.com", 80, lw_addr_hint_ipv4 | lw_addr_type_tcp);
		lacewing::error err = addr->resolve();
		if (err)
			lacewing::error_delete(err);
		else
			darkwireIP = addr->tostring(lw_addr_tostring_flag_remove_port);
		lacewing::address_delete(addr);
	}

	// Allow only from LAN addresses, and Darkwire
	// This does not check IPv6 addresses, you may want to do that
	return addr.substr(0, 3) == "10."sv || // class A private
		// Class B private is subsection of 172.16.x.x and not checked for here
		(addr.size() > "192.168.1."sv.size() && addr.substr(0, "192.168.1."sv.size()) == "192.168.1."sv) || // class C private
		addr == "127.0.0.1"sv || // localhost
		addr == "82.165.218.31"sv || addr == darkwireIP; // Darkwire
}

/**
 * @brief Handles connect requests. Server must respond with server.connect_response().
 * @param server The Bluewing server, always globalserver.
 * @param client The client requesting a connection.
 * @remarks
 * Clients will be at step 4 of handshake, so UDP is not ready yet. Blasting a message after connect_response() will usually fail.
 * Any write-interaction with client before connect_response() will result in undefined behavior,
 * but it is valid to write in this handler immediately after connect_response().
 * Calling connect_response() twice for a client will cause an error.
*/
void OnConnectRequest(lacewing::relayserver &server, std::shared_ptr<lacewing::relayserver::client> client)
{
	const std::string addr = client->getaddress();
	const lw_string addrW(u8_lw(client->getaddress()));

	// If IP was marked as misbehaving
	const auto entry = std::find_if(misbehavingIPList.begin(), misbehavingIPList.end(),
		[&](const MisbehavingIPEntry &b) { return b.ip == addr; });
	if (entry != misbehavingIPList.end())
	{
		const auto now = std::chrono::steady_clock::now();
		// Their entry has expired, discard it and continue
		if (entry->resetAt < now)
			misbehavingIPList.erase(entry);
		// They have committed too many infractions, they are currently banned
		else if (entry->disconnects > 3)
		{
			// Extend ban, and log only if the user isn't reconnect-spamming
			entry->resetAt = now + std::chrono::hours(entry->disconnects++ << 2);
			if (entry->nextLogLine < now)
			{
				std::cout << yellow << "Blocked connection attempt from IP "sv << addrW << ", banned due to "sv
					<< u8_lw(entry->reason) << '.' << lineEnd();
			}
			entry->nextLogLine = now + 1min;
			return server.connect_response(client, entry->reason.c_str());
		}
	}

	// Allow connection
	server.connect_response(client, std::string_view());
	UpdateTitle(server.clientcount());

	std::cout << green << TXT("New client ID ") << client->id() << ", IP "sv << addrW << " connected."sv << lineEnd();
	clientdata.push_back(std::make_unique<clientstats>(client));
}

/**
 * @brief Handles client disconnect events.
 * @param server The server, always globalserver.
 * @param client The client, never null.
 * @remarks
 * You may have disconnects reported via OnError, if the connection was not Relay.
*/
void OnDisconnect(lacewing::relayserver &server, std::shared_ptr<lacewing::relayserver::client> client)
{
	UpdateTitle(server.clientcount());
	std::string name = client->name();
	name = !name.empty() ? name : "[unset]"sv;
	const std::string addr = client->getaddress();

	// A client that is not Relay will not have called OnConnect, so we won't have a data for it
	const auto cd = ClientDataByClientPtr(client);
	std::cout << green << "Client ID "sv << client->id() << ", name "sv << u8_lw(name) << ", IP "sv << u8_lw(addr) << " disconnected."sv;
	if (cd != clientdata.cend())
		std::cout << " Uploaded "sv << (**cd).total.bytes << " bytes in "sv << (**cd).total.msg << " msgs total."sv;
	std::cout << lineEnd();

	// client.istrusted() indicates whether the client sent invalid Bluewing messages, and is getting kicked
	// for violations, or whether the client is disconnecting of its own accord.
	if (!client->istrusted() && !IsIPTrusted(addr))
	{
		const auto entry = std::find_if(misbehavingIPList.begin(), misbehavingIPList.end(), [&](const MisbehavingIPEntry & b) { return b.ip == addr; });
		if (entry == misbehavingIPList.end())
		{
			std::cout << yellow << "Due to malformed protocol usage, created a IP ban entry."sv << lineEnd();
			AddMisbehavingIPEntry(**cd, addr, "Broken Lacewing protocol", laceclock::now() + 30min);
		}
		else
		{
			std::cout << yellow << "Due to malformed protocol usage, increased their ban likelihood."sv << lineEnd();
			++entry->disconnects;
		}
	}
	if (cd != clientdata.cend())
		clientdata.erase(cd);
}

/**
 * @brief Ticks over second-based statistics, and bans users who have exceeded TCP upload cap.
 * @param timer The one-second timer, always globalmsgrecvcounttimer.
*/
void OnTimerTick(lacewing::timer timer)
{
	std::time_t rawtime = std::time(NULL);
	std::tm timeinfo = { 0 };
	std::time(&rawtime);
	// Gets time and separator. %T is locale-independent.
#ifdef _WIN32
	if (!localtime_s(&timeinfo, &rawtime))
		std::_tcsftime(timeBuffer, std::size(timeBuffer), TXT("%T | "), &timeinfo);
#else // !_WIN32
	if (localtime_r(&rawtime, &timeinfo))
		std::strftime(timeBuffer, std::size(timeBuffer), TXT("%T | "), &timeinfo);
#endif // _WIN32

	// We're in startup, and only want to update the time
	if (!timer)
		return;

	serverstats.in.highestSec.SetToMaxOfCurrentAndThis(serverstats.in.cur);
	serverstats.out.highestSec.SetToMaxOfCurrentAndThis(serverstats.out.cur);
	serverstats.in.total += serverstats.in.cur;
	serverstats.out.total += serverstats.out.cur;
	serverstats.in.lastSec = serverstats.in.cur;
	serverstats.out.lastSec = serverstats.out.cur;
	serverstats.in.cur = serverstats.out.cur = { 0, 0 };

	// Prepare new statistics line, and print it at bottom of screen
	if (isConsoleOutput)
	{
		lastTimeAndStatsSS << "Last sec received "sv << serverstats.in.lastSec.msg << " messages ("sv << serverstats.in.lastSec.bytes
			<< " bytes), forwarded "sv << serverstats.out.lastSec.msg << " ("sv << serverstats.out.lastSec.bytes << " bytes).\r"sv;
		lastTimeAndStats = lastTimeAndStatsSS.str();
		lastTimeAndStatsSS.clear();
		lastTimeAndStatsSS.str(lw_string());
		ReprintStatisticsLine();
	}

	// If user has pressed keys on console
	if (cinInputPending())
	{
		int cinKey = std::cin.get();
		// Space key: write statistics
		if (cinKey == TXT(' '))
			statsDump = true;
#ifndef _WIN32
		// User pressed Ctrl-Z for SIGTSTP on Linux, which normally sends 0x1F & Z, displays as ^Z.
		// or User pressed Ctrl-\ for SIGQUIT.
		else if (cinKey == (0x1F & origTerminalSettings.c_cc[VSUSP]) ||
			cinKey == (0x1F & origTerminalSettings.c_cc[VQUIT]))
		{
			statsDump = true;
		}
		// Allow Q to quit; useful for Visual Studio Linux Console pane, which ignores Ctrl-C
		else if (cinKey == TXT('q'))
			globalpump->post_eventloop_exit();
#endif // !_WIN32
		else // Unrecognised, do a warning beep
			std::cout << '\a';
	}

	// Dump total server statistics so far
	// Windows may trigger by pressing Ctrl-Break, Linux by pressing Ctrl-Z .
	if (statsDump)
	{
		statsDump = false;
		PrintTotalStatistics(false);
	}

	for (auto& c : clientdata)
	{
		if (!c->exceeded)
		{
			c->highestSec.SetToMaxOfCurrentAndThis(c->cur);
			c->total += c->cur;
			c->lastSec = c->cur;
			c->cur = { 0, 0 };
		}
	}

	if (tcpClientUploadCap)
	{
		// open clientdata as shared owner, or disconnect handler's erase may invalidate it while TimerTick is still using it
		for (auto cliData : clientdata)
		{
			if (!cliData->exceeded)
				continue;
			const std::string addr = cliData->client->getaddress();

			if (IsIPTrusted(addr))
				continue;

			std::string banReason = "You have been banned for heavy TCP usage."s + contactMsg;
			const auto banEntry = std::find_if(misbehavingIPList.begin(), misbehavingIPList.end(),
				[&](const MisbehavingIPEntry& b) { return b.ip == addr; });
			if (banEntry == misbehavingIPList.end())
				AddMisbehavingIPEntry(*cliData, addr, banReason, laceclock::now() + 1h);
			else
				++banEntry->disconnects;

			std::cout << red << "Client ID "sv << cliData->client->id() << ", IP "sv << u8_lw(addr) <<
				" dropped for heavy TCP upload ("sv << cliData->cur.bytes << " bytes in "sv << cliData->cur.msg << " msgs)"sv << lineEnd();
			const std::string kickReason = "You have exceeded the TCP upload limit."s + contactMsg;
			cliData->client->send(1, kickReason, 0);
			cliData->client->send(0, kickReason, 0);
			cliData->client->disconnect(nullptr, 1008); // 1008 = WebSocket Policy Violation code, used for rate limiting

			// disconnect() will usually call disconnect handler, but rarely won't.
			// If it does call the handler, the handler will delete the clientdata "cliData", so this for loop running through clientdata
			// is now invalid, so we have to break or we get exception from invalid iterator.
			// If it doesn't call the handler, we need to erase "cliData" or we'll get a disconnect re-attempted every timer tick.
			const auto a = ClientDataByClientPtr(cliData->client);
			if (a != clientdata.cend())
				clientdata.erase(a);
			break;
		}
	}
	UpdateTitle(globalserver->clientcount());
}

/**
 * @brief Handles Lacewing Blue server errors by reporting them to console.
 * @param server Server, always globalserver
 * @param error  Error struct
*/
void OnError(lacewing::relayserver &server, lacewing::error error)
{
	(void)server;

	std::string_view err = error->tostring();
	if (err.back() == '.')
		err.remove_suffix(1);
	std::cout << red << "Error occured: "sv << u8_lw(err) << ". Execution continues."sv << lineEnd();
}

/**
 * @brief Responds to messages from client to server directly.
 * @param server		Server, always globalserver
 * @param senderclient	Client sending, never null
 * @param blasted		If true, sent over UDP or faux-UDP, else sent over TCP.
 * @param subchannel	Subchannel, 0 to 255 inclusive.
 * @param data			The message
 * @param variant		The message variant (0 = UTF-8 text, 1 = int32 number, 2 = binary).
 * @remarks Bluewing library automatically verifies UTF-8 text in text variant messages, and that number is 4 bytes.
 * Text inside binary is not checked, as binary messages are opaque.
*/
void OnServerMessage(lacewing::relayserver &server, std::shared_ptr<lacewing::relayserver::client> senderclient,
	bool blasted, lw_ui8 subchannel, std::string_view data, lw_ui8 variant)
{
	(void)server;
	serverstats.in.cur.AddMsg(data.size());
	senderclient->updateactivity();

	// If you want to log all incoming messages to console e.g. for debug, here is a way
	if constexpr (false)
	{
		std::string name = senderclient->name();
		name = !name.empty() ? name : "[unset]"sv;

		std::cout << gray << "Message from client ID "sv << senderclient->id() << ", name "sv << u8_lw(name)
			<< ':' << lineEnd(false) << u8_lw(data) << lineEnd(false)
			<< "blasted = "sv << (blasted ? "yes"sv : "no"sv)
			<< ", subchannel = "sv << subchannel << ", variant = "sv << variant
			<< '.' << lineEnd();
	}

	// Ping reply (old style)
	if (subchannel == 0 && variant == 2 && data.size() == 0)
	{
		if (blasted)
			senderclient->blast(0, std::string_view{}, 2);
		else
			senderclient->send(0, std::string_view{}, 2);
		return;
	}

	// The default messages handled in bluewing-cpp-server, which are not required by Bluewing,
	// are only text messages that are TCP on subchannel 0.
	if (blasted || variant != 0 || subchannel != 0)
	{
		const std::string addr = senderclient->getaddress();
		std::cout << red << "Dropped server message from IP "sv << u8_lw(addr) << ", invalid type."sv << lineEnd();
		const auto cd = ClientDataByClientPtr(senderclient);
		if (cd != clientdata.cend())
		{
			// Add the final server msg to total
			(**cd).cur.AddMsg(data.size());

			if (IsIPTrusted(addr))
				return;

			if ((**cd).wastedServerMessages++ > 5)
			{
				const auto banEntry = GetMisbehavingEntryByIP(addr);
				if (banEntry == misbehavingIPList.end())
					AddMisbehavingIPEntry(**cd, addr, "Sending too many messages the server is not meant to handle."sv, laceclock::now() + 1h);
				else
					++banEntry->disconnects;
				const std::string kickReason = "You have been banned for sending too many server messages that the server is not "
					"designed to receive."s + contactMsg;
				senderclient->send(1, kickReason);
				senderclient->disconnect();
			}
		}
		return;
	}

	// Default bluewing-cpp-server messages include:
	// All users:
	// * A client can request their remote IP (added in build 40 of bluewing-cpp-server)
	//   "get my remote ip"
	//   Reply is client's remote IPv4 "1.2.3.4" or IPv6 "[xx]".
	// * A report of their own client statistics.
	//   "get stats"
	//   Reply includes msgs and bytes for last second, current second, highest seconds; LF-separated.
	//
	//
	// A user is trusted if their IP matches IsIPTrusted().
	// Trusted IPs have extra commands. If user is not trusted, the message is ignored.
	//
	// Trusted users:
	// * A report of server, including client list, channel list, ban list, and statistics.
	//   "send report"
	//   Reply is a detailed, LF-separated report.
	// * A request to immediately unban an IP.
	//   "unban 1.2.3.4" for IPv4 or "unban [xx]" for IPv6
	//   Reply is number of ban entries removed, or if it was not found in ban list.
	//
	// You can remove these handlers if you don't need them (or remove OnServerMessage entirely).

	// The remote IP request is "get my remote ip", and any user can request it.
	if (data == "get my remote ip"sv)
	{
		std::string msg = "IP: "s;
		msg += senderclient->getaddress();
		senderclient->send(0, msg);
		return;
	}
	if (data == "get stats"sv)
	{
		std::stringstream stats;
		const auto cd = ClientDataByClientPtr(senderclient);
		if (cd == clientdata.cend())
			stats << "No client data yet."sv;
		else
		{
			const clientstats& cliData = **cd;
			stats << "Stats:\r\n"sv
				<< "Last second: "sv << cliData.lastSec.msg << " msgs, "sv << cliData.lastSec.bytes << " bytes.\r\n"sv
				<< "Current on-going second: "sv << cliData.cur.msg << " msgs, "sv << cliData.cur.bytes << " bytes.\r\n"sv
				<< "Highest second for either: "sv << cliData.highestSec.msg << " msgs, "sv << cliData.highestSec.bytes << " bytes."sv;
		}
		senderclient->send(0, stats.str(), 0);
		return;
	}

	// Report client list, channel list, ban list, and server statistics
	if (data == "send report"sv || (data.size() > 6 && data.substr(0, 6) == "unban "sv))
	{
		const std::string addr = senderclient->getaddress();

		if (IsIPTrusted(addr))
		{
			std::stringstream str;
			str << std::boolalpha;
			// Enable the server's local user preferred date-time and large number format.
			// including thousands separators.
			str.imbue(std::locale(std::string()));

			if (data == "send report"sv)
			{
				str << "Reporting server status. Channel count: "sv << globalserver->channelcount() << ", client count: "sv << globalserver->clientcount() << ".\n\n"sv;
				str << "=== Channel list:\n"sv;
				{
					auto readLock = globalserver->lock_channellist.createReadLock();
					const auto& channels = globalserver->getchannels();
					for (auto& c : channels)
					{
						str << "\u2022 Channel \""sv << c->name() << "\", ID "sv << c->id() << ", hidden "sv << c->hidden() << ", autoclose "sv << c->autocloseenabled() << ", client list:\n"sv;
						auto chReadLock = c->lock.createReadLock();
						const auto& clientList = c->getclients();
						const auto& master = c->channelmaster();
						for (auto& cli : clientList)
						{
							str << u8"  \u25E6 Client ID "sv << cli->id() << ", name \""sv << cli->name() << "\"."sv;
							str << (cli == master ? " [channel master]\n"sv : "\n"sv);
						}
						str << '\n';
					}
					str << '\n';
				}

				{
					str << "=== Client list:\n"sv;
					auto readLock2 = globalserver->lock_clientlist.createReadLock();
					const auto& clients = globalserver->getclients();
					for (auto& c : clients)
					{
						str << "\u2022 Client \""sv << c->name() << "\", ID "sv << c->id() << ", address \""sv << c->getaddress() << "\".\n"sv;
						{
							const auto cd = ClientDataByClientPtr(c);
							if (cd != clientdata.cend())
							{
								str << "  Last second: sent "sv << (*cd)->lastSec.bytes << " bytes, "sv << (*cd)->lastSec.msg << " msgs.\n"sv;
								str << "  Total: sent "sv << (*cd)->total.bytes << " bytes, "sv << (*cd)->total.msg << " msgs.\n"sv;
							}
							else
								str << "  (no stats found)\n"sv;
						}

						str << "  Client's channel list:\n"sv;
						auto cliReadLock3 = c->lock.createReadLock();
						const auto& channelList2 = c->getchannels();
						if (channelList2.empty())
							str << "  (no channels)\n"sv;
						else
						{
							for (auto& ch : channelList2)
							{
								str << u8"  \u25E6 Channel ID "sv << ch->id() << ", \""sv << ch->name() << "\"."sv;
								str << (ch->channelmaster() == c ? " [this client is master]\n"sv : " [not master]\n"sv);
							}
						}
					}
				}

				const std::time_t curTime = time(NULL);
				const std::uint64_t secondsUp = std::max<std::uint64_t>(1, (std::uint64_t)std::ceil(difftime(curTime, startTime)));
				// Division is floor by default
				const std::uint64_t hours = secondsUp / (60ULL * 60ULL), minutes = (secondsUp / 60ULL) % 60ULL, seconds = secondsUp % 60ULL;
				str << "\n=== Total server stats so far:\n"sv
					<< "Last second: "sv << serverstats.in.lastSec.bytes << " bytes in, in "sv << serverstats.in.lastSec.msg << " msgs, "sv
					<< serverstats.out.lastSec.bytes << " bytes out, in "sv << serverstats.out.lastSec.msg << " msgs.\n"sv
					<< "Biggest second: "sv << serverstats.in.highestSec.bytes << " bytes in. "sv << serverstats.in.highestSec.msg << " msgs in. "sv
					<< serverstats.out.highestSec.bytes << " bytes out. "sv << serverstats.out.highestSec.msg << " msgs out.\n"
					<< "Average per second: "sv << (serverstats.in.total.bytes / secondsUp) << " bytes in. "sv << serverstats.in.total.msg << " msgs in. "sv
					<< (serverstats.out.total.bytes / secondsUp) << " bytes out. "sv << (serverstats.out.total.msg / secondsUp) << " msgs out.\n"sv
					<< "Total run: "sv << serverstats.in.total.bytes << " bytes in, in "sv << serverstats.in.total.msg << " msgs, "sv
					<< serverstats.out.total.bytes << " bytes out, in "sv << serverstats.out.total.msg << " msgs.\n"sv
					<< "Max num clients in this run: "sv << serverstats.maxClients << ". Max channels: "sv << serverstats.maxChannels << ".\n"sv
					<< "Start time: "sv << lw_u8(fulltimetostring(startTime)) << ". Current time: "sv << lw_u8(fulltimetostring(curTime)) << ".\n"sv
					<< "Hosting for: "sv << hours << " hrs, "sv << minutes << " mins, "sv << seconds << " seconds ("sv << secondsUp << " seconds total).\n"sv
					<< "\n=== Ban list has "sv << misbehavingIPList.size() << " entries:\n"sv;
				if (misbehavingIPList.empty())
					str << "  (list empty)"sv;
				else
				{
					std::tm* ptm;
					for (auto& b : misbehavingIPList)
					{
						const time_t resetAt = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()
							+ std::chrono::duration_cast<std::chrono::system_clock::duration>(b.resetAt - laceclock::now()));
						ptm = std::gmtime(&resetAt);
						// Format: hh:mm:ssPM 23/12/25
						char time[64];
						std::strftime(time, sizeof(time), "%I:%M:%S%p %x", ptm);
						str << "\u2022 "sv << b.ip << " : banned until "sv << time << " UTC, due to \""sv << b.reason
							<< "\", num disconnects "sv << b.disconnects << ". Client name at disconnect \""sv
							<< b.cliNameAtDisconnect << "\". Channel list at disconnect: "sv << b.chListAtDisconnect << ".\n"sv;
					}
				}
				str << "Report completed."sv;
			}
			else if (data.size() > 6 && data.substr(0, 6) == "unban "sv)
			{
				const std::string_view ipToUnban = data.substr(6);
				str << "Unbanning IP \""sv << ipToUnban << "\"... "sv;
				std::size_t numFound = 0;
				while (true)
				{
					auto banEntry = GetMisbehavingEntryByIP(ipToUnban);
					if (banEntry == misbehavingIPList.cend())
						break;
					misbehavingIPList.erase(banEntry);
					++numFound;
				}
				if (numFound == 0)
					str << "IP not found; failed."sv;
				else
					str << "IP found and removed in "sv << numFound << " entries."sv;
			}

			std::string msg = str.str();
			// Replace LF newlines with CRLF for Windows clients
			if (senderclient->getimplementationvalue() == lacewing::relayserver::client::clientimpl::Windows ||
				senderclient->getimplementationvalue() == lacewing::relayserver::client::clientimpl::Windows_Unicode)
			{
				for (std::size_t i = msg.find('\n'); i != std::string::npos; i = msg.find('\n', i + 2))
					msg.insert(i, 1, '\r');
			}
			senderclient->send(0, msg);
			return;
		}
	}

	// Otherwise, the message is assumed to be something the user intended to display on the console.
	// We don't have to sanitize name here (e.g. to prevent console cmds) due to ClientNames allowlist.
	std::string name = senderclient->name();
	name = !name.empty() ? name : "[unset]"sv;

	std::cout << gray << "Message from client ID "sv << senderclient->id()
		<< ", name "sv << u8_lw(name) << ':' << lineEnd(false)
		<< u8_lw(data) << lineEnd();
}

/**
 * Adds a message size and 1 to count of the client
 * @return true if client has not exceeded server usage limits
*/
bool IncrementClient(const std::shared_ptr<lacewing::relayserver::client>& client, std::size_t size, bool blasted)
{
	auto cd = ClientDataByClientPtr(client);
	if (cd != clientdata.end())
	{
		(**cd).cur.AddMsg(size);

		if (tcpClientUploadCap && !blasted)
		{
			(**cd).exceeded |= (**cd).cur.bytes > tcpClientUploadCap;
			return !(**cd).exceeded;
		}
	}
	return true;
}
void OnPeerMessage(lacewing::relayserver &server, std::shared_ptr<lacewing::relayserver::client> senderclient,
	std::shared_ptr<lacewing::relayserver::channel> viachannel, std::shared_ptr<lacewing::relayserver::client> receiverclient,
	bool blasted, lw_ui8 subchannel, std::string_view data, lw_ui8 variant)
{
	serverstats.in.cur.AddMsg(data.size());

	// UDP upload limit is 4/5 of TCP limit; if a TCP limit is set, a UDP one is too
	if (tcpClientUploadCap && blasted && serverstats.out.cur.bytes > totalUploadCap * 4 / 5)
	{
		server.clientmessage_permit(senderclient, viachannel, receiverclient, blasted, subchannel, data, variant, false);
		return;
	}

	// False means it's exceeded TCP limits (if TCP limit is off, this'll always return true)
	if (!IncrementClient(senderclient, data.size(), blasted))
	{
		server.clientmessage_permit(senderclient, viachannel, receiverclient, blasted, subchannel, data, variant, false);
		return;
	}

	serverstats.out.cur.AddMsg(data.size());
	server.clientmessage_permit(senderclient, viachannel, receiverclient, blasted, subchannel, data, variant, true);
}

void OnChannelMessage(lacewing::relayserver &server, std::shared_ptr<lacewing::relayserver::client> senderclient,
	std::shared_ptr<lacewing::relayserver::channel> channel,
	bool blasted, lw_ui8 subchannel, std::string_view data, lw_ui8 variant)
{
	serverstats.in.cur.AddMsg(data.size());

	// UDP upload limit is 4/5 of TCP limit; if a TCP limit is set, a UDP one is too
	if (tcpClientUploadCap && blasted && serverstats.out.cur.bytes > totalUploadCap * 4 / 5)
	{
		server.channelmessage_permit(senderclient, channel, blasted, subchannel, data, variant, false);
		return;
	}

	// False means it's exceeded TCP limits (if TCP limit is off, this'll always return true)
	if (!IncrementClient(senderclient, data.size(), blasted))
	{
		server.channelmessage_permit(senderclient, channel, blasted, subchannel, data, variant, false);
		return;
	}

	server.channelmessage_permit(senderclient, channel, blasted, subchannel, data, variant, true);
	serverstats.out.cur.AddMulti(channel->clientcount() - 1U, data.size());
}

// Until we have a better general error handler for Lacewing...
extern "C" void always_log(const char* c, ...)
{
	char output[1024];
	va_list v;
	va_start(v, c);
#ifdef _WIN32
	int numChars = vsprintf_s(output, std::size(output), c, v);
#else // !_WIN32
	int numChars = vsprintf(output, c, v);
#endif // _WIN32
	// always_log should always output valid data
	if (numChars <= 0)
		std::abort();

	std::string_view outputStr(output, numChars);
	if (outputStr.back() == '\n')
		outputStr.remove_suffix(1);
	if (outputStr.back() == '\r')
		outputStr.remove_suffix(1);

	// If this happens, this code needs to be designed to split the log into lines,
	// and output them with lineEnd(false) until last line
	// Currently always_log does not output multiple lines.
	assert(outputStr.find('\n') == std::string_view::npos);

#if lw_utf8_console
	std::cout << yellow << "(AL) "sv << outputStr << lineEnd();
#else // !lw_utf8_console
	wchar_t * output_wide = lw_char_to_wchar(output, static_cast<int>(outputStr.size()));
	std::wstring_view outputWideSV(output_wide);
	std::cout << yellow << "(AL) "sv << outputWideSV << lineEnd();
	free(output_wide);
#endif // lw_utf8_console
	va_end(v);
}

void GenerateFlashPolicy(int port)
{
#if lw_utf8_console
	lw_string filename = appFolder + u8"FlashPlayerPolicy.xml"s;
	// File already exists; just use it
	struct stat buffer;
	if (::stat(filename.c_str(), &buffer) == 0)
	{
		flashPolicyPath = filename;
		return;
	}

	lw_fstream forWriting(filename, std::ios::out | std::ios::binary);
	//FILE* forWriting = fopen(filename.c_str(), "wb");
	if (forWriting.bad())
	{
		std::cout << "Flash policy couldn't be created. Opening file \""sv << filename << "\" for writing in current app folder failed.\n"sv;
		return;
	}

	deleteFlashPolicyAtEndOfApp = true;

	forWriting << "<?xml version=\"1.0\"?>\n"
		"<!DOCTYPE cross-domain-policy SYSTEM \"/xml/dtds/cross-domain-policy.dtd\">\n"
		"<cross-domain-policy>\n"
		"\t<site-control permitted-cross-domain-policies=\"master-only\"/>\n"
		"\t<allow-access-from domain=\"*\" to-ports=\"843,"sv << port << ",583\" secure=\"false\" />\n"
		"</cross-domain-policy>"sv;
	forWriting.close();
	flashPolicyPath = filename;

#else // !lw_utf8_console
	lw_string filename = appFolder + TXT("FlashPlayerPolicy.xml"s);

	// File already exists; just use it
	DWORD policyAttr = GetFileAttributes(filename.c_str());
	if (policyAttr != INVALID_FILE_ATTRIBUTES && !(policyAttr & FILE_ATTRIBUTE_DIRECTORY))
	{
		flashPolicyPath = lw_u8(filename);
		return;
	}

	// We write UTF-8 (well, ASCII really), but open filename in UTF-16
	HANDLE forWriting = CreateFile(filename.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
	if (forWriting == NULL || forWriting == INVALID_HANDLE_VALUE)
	{
		std::cout << red << "Flash policy couldn't be created. Opening file \""sv << filename
			<< "\" for writing in current app folder failed."sv << lineEnd();
		return;
	}

	deleteFlashPolicyAtEndOfApp = true;

	std::stringstream flashPolicy;
	flashPolicy << "<?xml version=\"1.0\"?>\n"sv
		"<!DOCTYPE cross-domain-policy SYSTEM \"/xml/dtds/cross-domain-policy.dtd\">\n"sv
		"<cross-domain-policy>\n"sv
		"\t<site-control permitted-cross-domain-policies=\"master-only\"/>\n"sv
		"\t<allow-access-from domain=\"*\" to-ports=\"843," << port << ",583\" secure=\"false\" />\n"sv
		"</cross-domain-policy>"sv;
	const std::string policyStr = flashPolicy.str();
	if (!WriteFile(forWriting, policyStr.c_str(), (DWORD)policyStr.size(), NULL, NULL))
	{
		std::cout << red << "Flash policy couldn't be created. Writing to file "sv << filename << " failed."sv << lineEnd();
		CloseHandle(forWriting);
		DeleteFile(filename.c_str());
		return;
	}

	CloseHandle(forWriting);
	flashPolicyPath = lw_u8(filename);
#endif // lw_utf8_console
}

#ifdef _WIN32
// This CloseHandler is spawned by OS in a separate thread to main(), so output will be unsynced,
// making it particularly messy in startup when you're waiting for user input and get a Ctrl-C instead.
// We don't write to std::cout here, unless we know server is running - which is when globalpump is set.
BOOL WINAPI CloseHandler(DWORD ctrlType)
{
	// This is used for cold restarts, and sometimes for mid-way statistics like in ping
	if (ctrlType == CTRL_BREAK_EVENT)
	{
		if (globalpump)
			statsDump = true;
		return TRUE;
	}

	// Close, logoff and shutdown events will terminate app when this handler returns
	const bool appDiesAfterReturn = ctrlType != CTRL_C_EVENT;

	// Ctrl-C is traditional exit-console event. Close is user pressing close on window.
	// Note that logoff and shutdown is not run for most consoles, only for services:
	// https://stackoverflow.com/a/74376684
	if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_CLOSE_EVENT ||
		ctrlType == CTRL_LOGOFF_EVENT || ctrlType == CTRL_SHUTDOWN_EVENT)
	{
		// Don't wait for user to press a key to end app (if we were going to)
		if (appDiesAfterReturn)
			requestUserInput = false;

		// Only trigger once
		if (!shutdowned)
		{
			shutdowned = true;

			if (globalpump)
			{
				std::cout << red << "Got a close signal, ending app."sv << lineEnd();
				globalpump->post_eventloop_exit();
			}
		}

		if (appDiesAfterReturn)
		{
			while (globalpump)
				Sleep(25);
		}

		return TRUE;
	}

	// Other handler types are reserved
	return FALSE;
}

// Returns true if std::cin has a character to report. Uses OS-specific methods.
bool cinInputPending()
{
	// _kbhit() is MS specific for seeing if cin has data, there is no cross-compatible C++ way
	// Internally, it delegates to Windows-specific PeekConsoleInputEvents()
	return _kbhit();
}

#else // !_WIN32

// POSIX may invoke this on any unblocked thread, including one interrupted during pump work.
// Write the message directly and request exit through the pump's signal pipe.
// Handles user interrupts and OS interrupts.
void CloseHandler(const int sig)
{
	// The OS does defer the same signal re-running, but different signal codes can interrupt a signal handler,
	// e.g. a SIGQUIT can interrupt a SIGINT handler. Signals can interrupt a thread at any instruction.
	// SIGINT is Ctrl-C; SIGQUIT is Ctrl-Z.
	//
	// For more info on signals:
	// https://unix.stackexchange.com/a/317496
	//
	// What functions you can call in a handler is heavily limited:
	// https://stackoverflow.com/a/2056565
	// Due to that we cannot write to std::cout, call printf, post a function to event pump; we could manually use write,
	// but that's five separate calls and not really worth doing.

	// Ctrl-Z: post stats
	if (sig == SIGQUIT)
	{
		statsDump = true;
		return;
	}

	// SIGHUP: May be tmux/screen user signing off
	// Nowadays, SIGHUP often means a config file refresh, but we don't use configurations
	if (sig == SIGHUP || sig == SIGCONT)
		return;

	// Only trigger once
	if (!shutdowned)
	{
		shutdowned = true;

		// App dies after exit for most signals. Ctrl-C is considered graceful user exit request,
		// so we still ask for keypress on end of app. Every other signal, we don't ask.
		if (sig != SIGINT)
			requestUserInput = false;

		if (globalpump)
			globalpump->post_eventloop_exit();
	}
}

// Returns true if std::cin has a character to report. Uses OS-specific methods.
bool cinInputPending()
{
	// Terminal must not be line-buffered for this to work.
	fd_set set;
	struct timeval timeout;

	// Clear the set
	FD_ZERO(&set);
	FD_SET(STDIN_FILENO, &set);

	// Set timeout to zero for non-blocking behavior
	timeout.tv_sec = 0;
	timeout.tv_usec = 0;

	// Check if input is available - as cin is line-buffered by default,
	// no input is reported until a newline (enter key) is pressed
	return select(STDIN_FILENO + 1, &set, NULL, NULL, &timeout) > 0;
}

#endif // _WIN32
