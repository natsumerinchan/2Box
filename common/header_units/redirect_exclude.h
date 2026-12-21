#pragma once

// 路径重定向排除名单的共享辅助函数（2Box 主程序与 MemoryDll 共用）。
// 注意：该头文件会被包含在 C++ 模块全局片段中，因此只使用 Win32 / C 运行库类型，不包含 C++ 标准库头文件。

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

// 规范化后的排除名单文本缓冲区所需容量（wchar_t 个数）
#define REDIRECT_EXCLUDE_TEXT_CAPACITY 65536

#ifdef __cplusplus
extern "C" {
#endif

// 将多行文本规范化为排除名单：每行一个路径；去除首尾空白与成对引号、展开 %ENV% 环境变量、统一反斜杠、
// 去掉末尾多余反斜杠（盘符根目录除外）、忽略空行、按不区分大小写去重。
// 结果写入 outText（以 \r\n 分隔、无结尾换行），返回条目数；-1 表示失败（如缓冲区不足）。
int redirect_exclude_normalize_text(const wchar_t* rawText, wchar_t* outText, int outCapacity);

// 读取排除名单配置文件（支持 UTF-8、带 BOM 的 UTF-8 / UTF-16LE），规范化后输出到 outText。
// 文件不存在视为空名单并返回 0；-1 表示其他失败。
int redirect_exclude_load_text(const wchar_t* filePath, wchar_t* outText, int outCapacity);

// 规范化 rawText 并以 UTF-8（无 BOM、CRLF 换行）写入 filePath（自动创建父目录）；返回条目数，-1 表示失败。
int redirect_exclude_save_text(const wchar_t* filePath, const wchar_t* rawText);

// 判断路径是否命中排除名单。path 可为任意大小写；normalizedText 为 normalize/load 的输出。
// 命中规则：路径等于条目，或以“条目\”开头（目录边界），比较时不区分大小写。
int redirect_exclude_matches(const wchar_t* path, const wchar_t* normalizedText);

#ifdef __cplusplus
}
#endif
