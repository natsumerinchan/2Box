// 路径重定向排除名单的共享辅助实现（普通翻译单元，可独立编译测试）。
// 2Box 主程序与 MemoryDll 各自编译一份；只依赖 Win32 与 C++ 标准库。

#include "redirect_exclude.h"

#include <string>
#include <string_view>
#include <vector>
#include <cwctype>
#include <algorithm>
#include <wchar.h>
#include <shlobj_core.h>

#pragma comment(lib, "shell32.lib")

namespace
{
	bool is_blank_char(wchar_t ch)
	{
		return ch == L' ' || ch == L'\t' || ch == L'\r' || ch == L'\n';
	}

	std::wstring trim(std::wstring_view text)
	{
		std::size_t begin = 0;
		std::size_t end = text.size();
		while (begin < end && is_blank_char(text[begin]))
		{
			++begin;
		}
		while (end > begin && is_blank_char(text[end - 1]))
		{
			--end;
		}
		return std::wstring{text.substr(begin, end - begin)};
	}

	std::wstring expand_environment(std::wstring_view text)
	{
		if (text.find(L'%') == std::wstring_view::npos)
		{
			return std::wstring{text};
		}
		const std::wstring input{text};
		const DWORD required = ExpandEnvironmentStringsW(input.c_str(), nullptr, 0);
		if (required == 0)
		{
			return input;
		}
		std::wstring output(required, L'\0');
		const DWORD written = ExpandEnvironmentStringsW(input.c_str(), output.data(), required);
		if (written == 0 || written > required)
		{
			return input;
		}
		// written 包含结尾的 NUL
		output.resize(written - 1);
		return output;
	}

	bool normalize_entry(std::wstring_view raw, std::wstring& result)
	{
		std::wstring entry = trim(raw);
		if (entry.size() >= 2
			&& ((entry.front() == L'"' && entry.back() == L'"')
				|| (entry.front() == L'\'' && entry.back() == L'\'')))
		{
			entry = trim(std::wstring_view{entry}.substr(1, entry.size() - 2));
		}
		if (entry.empty())
		{
			return false;
		}
		entry = expand_environment(entry);
		for (wchar_t& ch : entry)
		{
			if (ch == L'/')
			{
				ch = L'\\';
			}
		}
		// 去掉末尾多余反斜杠；盘符根目录（如 C:\）保留
		while (entry.size() > 1 && entry.back() == L'\\')
		{
			if (entry.size() == 3 && entry[1] == L':')
			{
				break;
			}
			entry.pop_back();
		}
		// 单独的 "C:" 规范化为 "C:\"
		if (entry.size() == 2 && entry[1] == L':')
		{
			entry.push_back(L'\\');
		}
		result = std::move(entry);
		return true;
	}

	bool equals_ignore_case(std::wstring_view lhs, std::wstring_view rhs)
	{
		if (lhs.size() != rhs.size())
		{
			return false;
		}
		for (std::size_t i = 0; i < lhs.size(); ++i)
		{
			if (std::towlower(lhs[i]) != std::towlower(rhs[i]))
			{
				return false;
			}
		}
		return true;
	}

		std::vector<std::wstring> parse_entries(std::wstring_view text)
	{
		std::vector<std::wstring> entries;
		std::size_t pos = 0;
		while (pos <= text.size())
		{
			std::size_t end = pos;
			while (end < text.size() && text[end] != L'\r' && text[end] != L'\n')
			{
				++end;
			}
			const bool atEnd = end == text.size();
			const std::wstring_view line = text.substr(pos, end - pos);
			pos = end;
			while (pos < text.size() && (text[pos] == L'\r' || text[pos] == L'\n'))
			{
				++pos;
			}

			std::wstring entry;
			if (normalize_entry(line, entry))
			{
				bool duplicated = false;
				for (const std::wstring& existing : entries)
				{
					if (equals_ignore_case(existing, entry))
					{
						duplicated = true;
						break;
					}
				}
				if (!duplicated)
				{
					entries.push_back(std::move(entry));
				}
			}
			if (atEnd)
			{
				break;
			}
		}
		return entries;
	}

	bool write_text_result(const std::wstring& joined, wchar_t* outText, int outCapacity)
	{
		if (!outText || outCapacity <= 0)
		{
			return false;
		}
		if (joined.size() + 1 > static_cast<std::size_t>(outCapacity))
		{
			return false;
		}
		wcscpy_s(outText, static_cast<rsize_t>(outCapacity), joined.c_str());
		return true;
	}

	bool read_file_bytes(const wchar_t* filePath, std::vector<unsigned char>& bytes, bool& notFound)
	{
		notFound = false;
		const HANDLE handle = CreateFileW(filePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
		                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
		if (handle == INVALID_HANDLE_VALUE)
		{
			const DWORD error = GetLastError();
			if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)
			{
				notFound = true;
			}
			return false;
		}
		LARGE_INTEGER size{};
		bool ok = GetFileSizeEx(handle, &size) != FALSE && size.QuadPart >= 0 && size.QuadPart <= 4 * 1024 * 1024;
		if (ok)
		{
			bytes.resize(static_cast<std::size_t>(size.QuadPart));
			std::size_t total = 0;
			while (total < bytes.size())
			{
				DWORD read = 0;
				const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(bytes.size() - total, 1u << 20));
				if (!ReadFile(handle, bytes.data() + total, chunk, &read, nullptr) || read == 0)
				{
					ok = false;
					break;
				}
				total += read;
			}
		}
		CloseHandle(handle);
		return ok;
	}

	bool decode_file_bytes(const std::vector<unsigned char>& bytes, std::wstring& text)
	{
		if (bytes.size() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
		{
			// UTF-16LE（带 BOM）
			const std::size_t count = (bytes.size() - 2) / 2;
			text.resize(count);
			for (std::size_t i = 0; i < count; ++i)
			{
				text[i] = static_cast<wchar_t>(bytes[2 + i * 2] | (static_cast<unsigned int>(bytes[2 + i * 2 + 1]) << 8));
			}
			return true;
		}
		std::size_t offset = 0;
		if (bytes.size() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
		{
			offset = 3;
		}
		if (bytes.size() == offset)
		{
			text.clear();
			return true;
		}
		const int length = static_cast<int>(bytes.size() - offset);
		const int required = MultiByteToWideChar(CP_UTF8, 0, reinterpret_cast<const char*>(bytes.data() + offset), length, nullptr, 0);
		if (required <= 0)
		{
			return false;
		}
		text.resize(static_cast<std::size_t>(required));
		return MultiByteToWideChar(CP_UTF8, 0, reinterpret_cast<const char*>(bytes.data() + offset), length, text.data(), required) > 0;
	}

	bool ensure_parent_directory(const std::wstring& filePath)
	{
		const std::size_t slash = filePath.find_last_of(L"\\/");
		if (slash == std::wstring::npos || slash == 0)
		{
			return true;
		}
		const std::wstring parent = filePath.substr(0, slash);
		const int result = SHCreateDirectoryExW(nullptr, parent.c_str(), nullptr);
		return result == ERROR_SUCCESS || result == ERROR_ALREADY_EXISTS || result == ERROR_FILE_EXISTS;
	}

	bool write_file_bytes(const wchar_t* filePath, const std::vector<unsigned char>& bytes)
	{
		const HANDLE handle = CreateFileW(filePath, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
		if (handle == INVALID_HANDLE_VALUE)
		{
			return false;
		}
		std::size_t total = 0;
		bool ok = true;
		while (total < bytes.size())
		{
			DWORD written = 0;
			const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(bytes.size() - total, 1u << 20));
			if (!WriteFile(handle, bytes.data() + total, chunk, &written, nullptr) || written == 0)
			{
				ok = false;
				break;
			}
			total += written;
		}
		CloseHandle(handle);
		return ok;
	}
}

extern "C"
{
	int redirect_exclude_normalize_text(const wchar_t* rawText, wchar_t* outText, int outCapacity)
	{
		if (!rawText || !outText || outCapacity <= 0)
		{
			return -1;
		}
		outText[0] = L'\0';
		try
		{
			const std::vector<std::wstring> entries = parse_entries(rawText);
			std::wstring joined;
			for (const std::wstring& entry : entries)
			{
				if (!joined.empty())
				{
					joined += L"\r\n";
				}
				joined += entry;
			}
			if (!write_text_result(joined, outText, outCapacity))
			{
				return -1;
			}
			return static_cast<int>(entries.size());
		}
		catch (...)
		{
			return -1;
		}
	}

	int redirect_exclude_load_text(const wchar_t* filePath, wchar_t* outText, int outCapacity)
	{
		if (!filePath || !outText || outCapacity <= 0)
		{
			return -1;
		}
		outText[0] = L'\0';
		try
		{
			std::vector<unsigned char> bytes;
			bool notFound = false;
			if (!read_file_bytes(filePath, bytes, notFound))
			{
				return notFound ? 0 : -1;
			}
			std::wstring text;
			if (!decode_file_bytes(bytes, text))
			{
				return -1;
			}
			return redirect_exclude_normalize_text(text.c_str(), outText, outCapacity);
		}
		catch (...)
		{
			return -1;
		}
	}

	int redirect_exclude_save_text(const wchar_t* filePath, const wchar_t* rawText)
	{
		if (!filePath || !rawText)
		{
			return -1;
		}
		try
		{
			const std::vector<std::wstring> entries = parse_entries(rawText);
			std::wstring joined;
			for (const std::wstring& entry : entries)
			{
				if (!joined.empty())
				{
					joined += L"\r\n";
				}
				joined += entry;
			}
			std::vector<unsigned char> bytes;
			if (!joined.empty())
			{
				const int required = WideCharToMultiByte(CP_UTF8, 0, joined.c_str(), static_cast<int>(joined.size()), nullptr, 0, nullptr, nullptr);
				if (required <= 0)
				{
					return -1;
				}
				bytes.resize(static_cast<std::size_t>(required));
				if (WideCharToMultiByte(CP_UTF8, 0, joined.c_str(), static_cast<int>(joined.size()),
				                        reinterpret_cast<char*>(bytes.data()), required, nullptr, nullptr) <= 0)
				{
					return -1;
				}
			}
			const std::wstring path{filePath};
			if (!ensure_parent_directory(path))
			{
				return -1;
			}
			if (!write_file_bytes(path.c_str(), bytes))
			{
				return -1;
			}
			return static_cast<int>(entries.size());
		}
		catch (...)
		{
			return -1;
		}
	}

	int redirect_exclude_matches(const wchar_t* path, const wchar_t* normalizedText)
	{
		if (!path || !normalizedText || !normalizedText[0])
		{
			return 0;
		}
		try
		{
			const std::wstring pathText{path};
			std::wstring lowerPath(pathText.size(), L'\0');
			for (std::size_t i = 0; i < pathText.size(); ++i)
			{
				lowerPath[i] = std::towlower(pathText[i]);
			}

			const std::wstring_view text{normalizedText};
			std::size_t pos = 0;
			while (pos < text.size())
			{
				std::size_t end = pos;
				while (end < text.size() && text[end] != L'\r' && text[end] != L'\n')
				{
					++end;
				}
				const std::wstring_view entryView = text.substr(pos, end - pos);
				pos = end;
				while (pos < text.size() && (text[pos] == L'\r' || text[pos] == L'\n'))
				{
					++pos;
				}
				if (entryView.empty())
				{
					continue;
				}
				std::wstring lowerEntry(entryView.size(), L'\0');
				for (std::size_t i = 0; i < entryView.size(); ++i)
				{
					lowerEntry[i] = std::towlower(entryView[i]);
				}
				if (lowerPath.size() < lowerEntry.size())
				{
					continue;
				}
				if (lowerPath.compare(0, lowerEntry.size(), lowerEntry) != 0)
				{
					continue;
				}
				if (lowerPath.size() == lowerEntry.size()
					|| lowerPath[lowerEntry.size()] == L'\\'
					|| lowerEntry.back() == L'\\')
				{
					return 1;
				}
			}
			return 0;
		}
		catch (...)
		{
			return 0;
		}
	}
}
