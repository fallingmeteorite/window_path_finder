use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Write};
use std::mem;
use std::path::Path;
use std::ptr;
use std::thread;
use std::time::Duration;

use serde::Deserialize;
use winapi::shared::minwindef::{DWORD, FALSE, TRUE, UINT};
use winapi::shared::windef::POINT;
use winapi::um::handleapi::{CloseHandle, INVALID_HANDLE_VALUE};
use winapi::um::processthreadsapi::OpenProcess;
use winapi::um::securitybaseapi::{AllocateAndInitializeSid, CheckTokenMembership, FreeSid};
use winapi::um::tlhelp32::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
    Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use winapi::um::winbase::QueryFullProcessImageNameW;
use winapi::um::winnt::{
    DOMAIN_ALIAS_RID_ADMINS, PROCESS_QUERY_LIMITED_INFORMATION, PSID, SECURITY_BUILTIN_DOMAIN_RID,
    SID_IDENTIFIER_AUTHORITY,
};
use winapi::um::winuser::{
    GetAsyncKeyState, GetClassNameW, GetCursorPos, GetWindowTextW, GetWindowThreadProcessId,
    WindowFromPoint,
};
use winapi::um::winver::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use winapi::shared::minwindef::LPVOID;
use winapi::ctypes::c_void;

// ---------- 配置结构 ----------
#[derive(Debug, Deserialize)]
struct Config {
    exclude_prefixes: Vec<String>,
}

// ---------- 管理员检查 ----------
#[cfg(windows)]
fn is_running_as_admin() -> bool {
    unsafe {
        let mut sia = SID_IDENTIFIER_AUTHORITY {
            Value: [0, 0, 0, 0, 0, 5],
        };
        let mut administrators_sid: PSID = std::ptr::null_mut();
        let mut is_member = 0;

        if AllocateAndInitializeSid(
            &mut sia,
            2,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut administrators_sid,
        ) == 0
        {
            return false;
        }

        let result = CheckTokenMembership(std::ptr::null_mut(), administrators_sid, &mut is_member);
        FreeSid(administrators_sid);

        result != 0 && is_member != 0
    }
}

#[cfg(not(windows))]
fn is_running_as_admin() -> bool {
    false
}

// ---------- 辅助函数 ----------
fn press_any_key_to_continue() {
    println!();
    print!("按任意键退出...");
    io::stdout().flush().unwrap();
    let _ = io::stdin().read_line(&mut String::new());
}

/// 替换配置中的占位符为实际环境变量值
fn expand_placeholder(s: &str) -> String {
    let placeholders = [
        ("$SystemRoot", "SystemRoot"),
        ("$ProgramFiles", "ProgramFiles"),
        ("$ProgramFiles(x86)", "ProgramFiles(x86)"),
    ];
    let mut result = s.to_string();

    for (placeholder, env_var) in &placeholders {
        if let Ok(val) = std::env::var(env_var) {
            result = result.replace(placeholder, &val);
        } else {
            eprintln!(
                "警告: 环境变量 {} 未定义，占位符 {} 将不会被替换",
                env_var, placeholder
            );
        }
    }
    result
}

/// 加载配置，若文件不存在则退出
fn load_config() -> Config {
    let config_path = "filter_config.yaml";
    match File::open(config_path) {
        Ok(file) => {
            let config: Config =
                serde_yaml::from_reader(file).expect("解析 filter_config.yaml 失败，请检查格式");
            config
        }
        Err(e) => {
            eprintln!("错误: 无法打开配置文件 '{}'", config_path);
            eprintln!("请确保该文件存在于当前目录，并包含 'exclude_prefixes' 列表。");
            eprintln!("错误详情: {}", e);
            press_any_key_to_continue();
            std::process::exit(1);
        }
    }
}

/// 将配置中的每个前缀进行占位符展开，并转为小写（用于不区分大小写比较）
fn build_exclude_prefixes(config: &Config) -> Vec<String> {
    let mut prefixes = Vec::new();
    for raw in &config.exclude_prefixes {
        let expanded = expand_placeholder(raw);
        let normalized = if !expanded.ends_with('\\') {
            format!("{}\\", expanded)
        } else {
            expanded
        };
        prefixes.push(normalized.to_lowercase());
    }
    let set: HashSet<_> = prefixes.into_iter().collect();
    set.into_iter().collect()
}

/// 判断是否为系统路径（检查是否以任何配置的前缀开头）
fn is_system_path(path: &str, exclude_prefixes: &[String]) -> bool {
    let path_lower = path.to_lowercase();
    for prefix in exclude_prefixes {
        if path_lower.starts_with(prefix) {
            return true;
        }
    }
    false
}

// ---------- 获取所有模块的完整路径 ----------
fn get_process_module_paths(pid: u32) -> Vec<String> {
    let mut paths = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
        if snapshot == INVALID_HANDLE_VALUE {
            return paths;
        }

        let mut entry: MODULEENTRY32W = mem::zeroed();
        entry.dwSize = mem::size_of::<MODULEENTRY32W>() as DWORD;

        if Module32FirstW(snapshot, &mut entry) == TRUE {
            loop {
                let path = String::from_utf16_lossy(&entry.szExePath)
                    .trim_end_matches('\0')
                    .to_string();
                paths.push(path);

                if Module32NextW(snapshot, &mut entry) == FALSE {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
    }
    paths
}

// ---------- 获取进程的父进程 ID ----------
fn get_parent_pid(pid: u32) -> Option<u32> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry: PROCESSENTRY32W = mem::zeroed();
        entry.dwSize = mem::size_of::<PROCESSENTRY32W>() as DWORD;
        if Process32FirstW(snapshot, &mut entry) == TRUE {
            loop {
                if entry.th32ProcessID == pid {
                    CloseHandle(snapshot);
                    return Some(entry.th32ParentProcessID);
                }
                if Process32NextW(snapshot, &mut entry) == FALSE {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
        None
    }
}

// ---------- 根据进程 ID 获取进程完整路径 ----------
fn get_process_path(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if handle.is_null() {
            return None;
        }
        let mut buffer = [0u16; 1024];
        let mut size = buffer.len() as DWORD;
        let success = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if success == TRUE {
            Some(String::from_utf16_lossy(&buffer[..size as usize]))
        } else {
            None
        }
    }
}

// ---------- 从可执行文件读取产品名称 ----------
/// 从可执行文件路径读取版本资源中的 ProductName 或 FileDescription
fn get_product_name(file_path: &str) -> Option<String> {
    let wide_path: Vec<u16> = file_path.encode_utf16().chain(Some(0)).collect();
    unsafe {
        // 1. 获取版本信息大小
        let mut handle = 0;
        let info_size = GetFileVersionInfoSizeW(wide_path.as_ptr(), &mut handle);
        if info_size == 0 {
            return None;
        }

        // 2. 分配缓冲区并读取版本信息
        let mut buffer = vec![0u8; info_size as usize];
        if GetFileVersionInfoW(wide_path.as_ptr(), 0, info_size, buffer.as_mut_ptr() as LPVOID) == 0 {
            return None;
        }

        // 3. 查询语言和代码页列表（Translation）
        let sub_block_trans = "\\VarFileInfo\\Translation\0";
        let sub_block_trans_wide: Vec<u16> = sub_block_trans.encode_utf16().collect();
        let mut translation_ptr: *mut c_void = ptr::null_mut();
        let mut translation_len: UINT = 0;
        let found = VerQueryValueW(
            buffer.as_ptr() as LPVOID,
            sub_block_trans_wide.as_ptr(),
            &mut translation_ptr,
            &mut translation_len,
        );

        if found == 0 || translation_ptr.is_null() || translation_len == 0 {
            // 如果没有 Translation，尝试默认语言（英语-美国）
            return query_version_string(&buffer, "040904B0", "ProductName")
                .or_else(|| query_version_string(&buffer, "040904B0", "FileDescription"));
        }

        // translation_len 是字节数，每个语言项是 2 个 WORD（共 4 字节）
        let count = translation_len as usize / 4;
        let translations = std::slice::from_raw_parts(translation_ptr as *const u32, count);

        // 遍历所有语言，优先查找 ProductName
        for &lang_cp in translations {
            let lang = lang_cp & 0xFFFF;
            let cp = (lang_cp >> 16) & 0xFFFF;
            let sub_block = format!("\\StringFileInfo\\{:04X}{:04X}\\ProductName", lang, cp);
            if let Some(name) = query_version_string(&buffer, &sub_block, "") {
                return Some(name);
            }
        }

        // 如果都没有 ProductName，尝试 FileDescription
        for &lang_cp in translations {
            let lang = lang_cp & 0xFFFF;
            let cp = (lang_cp >> 16) & 0xFFFF;
            let sub_block = format!("\\StringFileInfo\\{:04X}{:04X}\\FileDescription", lang, cp);
            if let Some(desc) = query_version_string(&buffer, &sub_block, "") {
                return Some(desc);
            }
        }

        None
    }
}

/// 辅助函数：查询指定子块（如 "\\StringFileInfo\\040904B0\\ProductName"）
unsafe fn query_version_string(buffer: &[u8], sub_block: &str, _dummy: &str) -> Option<String> {
    let sub_block_wide: Vec<u16> = sub_block.encode_utf16().chain(Some(0)).collect();
    let mut value_ptr: *mut c_void = ptr::null_mut();
    let mut value_len: UINT = 0;
    if VerQueryValueW(
        buffer.as_ptr() as LPVOID,
        sub_block_wide.as_ptr(),
        &mut value_ptr,
        &mut value_len,
    ) != 0 && !value_ptr.is_null() && value_len > 0
    {
        // value_len 包含终止符，实际长度要减 1
        let slice = std::slice::from_raw_parts(value_ptr as *const u16, (value_len - 1) as usize);
        Some(String::from_utf16_lossy(slice))
    } else {
        None
    }
}

// ---------- 主程序 ----------
fn main() {
    if !is_running_as_admin() {
        println!("错误: 程序需要管理员权限才能运行。");
        println!("请以管理员身份重新启动此程序。");
        press_any_key_to_continue();
        std::process::exit(1);
    }

    // 加载配置并构建排除前缀列表
    let config = load_config();
    let exclude_prefixes = build_exclude_prefixes(&config);

    println!("按 F12 获取当前鼠标所在窗口的进程信息，并显示其加载的非系统 DLL（完整路径）");
    println!("按 Ctrl+C 退出程序");
    println!(
        "排除规则从 filter_config.yaml 读取，当前共有 {} 个前缀规则。",
        exclude_prefixes.len()
    );
    println!("（所有路径比较不区分大小写）\n");
    println!("提示：程序会自动追溯父进程以获取宿主程序名称（若有）。\n");

    const SEP: &str = "==================================================";
    const SUB_SEP: &str = "--------------------------------------------------";

    loop {
        unsafe {
            // 检测 F12 按键 (VK_F12 = 0x7B)
            if (GetAsyncKeyState(0x7B) as u16) & 0x8000 != 0 {
                let mut point = POINT { x: 0, y: 0 };
                if GetCursorPos(&mut point) == TRUE {
                    let hwnd = WindowFromPoint(point);
                    if hwnd != ptr::null_mut() {
                        let mut pid = 0;
                        GetWindowThreadProcessId(hwnd, &mut pid);
                        if pid != 0 {
                            // --- 窗口标题 ---
                            let mut title_buf = [0u16; 256];
                            let title_len = GetWindowTextW(
                                hwnd,
                                title_buf.as_mut_ptr(),
                                title_buf.len() as i32,
                            );
                            let title = if title_len > 0 {
                                String::from_utf16_lossy(&title_buf[..title_len as usize])
                            } else {
                                String::from("(无标题)")
                            };

                            // --- 窗口类名 ---
                            let mut class_buf = [0u16; 256];
                            let class_len =
                                GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32);
                            let class = if class_len > 0 {
                                String::from_utf16_lossy(&class_buf[..class_len as usize])
                            } else {
                                String::from("(无类名)")
                            };

                            // --- 当前进程路径 ---
                            let mut current_process_path = String::from("(无法获取)");
                            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                            if !handle.is_null() {
                                let mut buffer = [0u16; 1024];
                                let mut size = buffer.len() as DWORD;
                                let success = QueryFullProcessImageNameW(
                                    handle,
                                    0,
                                    buffer.as_mut_ptr(),
                                    &mut size,
                                );
                                if success == TRUE {
                                    current_process_path =
                                        String::from_utf16_lossy(&buffer[..size as usize]);
                                }
                                CloseHandle(handle);
                            }

                            // --- 当前进程产品名（仅用于回退） ---
                            let current_product = if current_process_path != "(无法获取)" {
                                get_product_name(&current_process_path)
                                    .unwrap_or_else(|| {
                                        Path::new(&current_process_path)
                                            .file_stem()
                                            .and_then(|s| s.to_str())
                                            .map(|s| s.to_string())
                                            .unwrap_or_else(|| "未知".to_string())
                                    })
                            } else {
                                "未知".to_string()
                            };

                            // --- 总是尝试获取父进程 ---
                            let (final_process_path, final_product_name) = {
                                if let Some(parent_pid) = get_parent_pid(pid) {
                                    if let Some(parent_path) = get_process_path(parent_pid) {
                                        let parent_product = get_product_name(&parent_path)
                                            .unwrap_or_else(|| {
                                                Path::new(&parent_path)
                                                    .file_stem()
                                                    .and_then(|s| s.to_str())
                                                    .map(|s| s.to_string())
                                                    .unwrap_or_else(|| "未知".to_string())
                                            });
                                        (parent_path, parent_product)
                                    } else {
                                        (current_process_path.clone(), current_product.clone())
                                    }
                                } else {
                                    (current_process_path.clone(), current_product.clone())
                                }
                            };

                            // --- 枚举该进程的所有模块路径（使用当前窗口进程 PID） ---
                            let all_module_paths = get_process_module_paths(pid);

                            // 过滤出非系统的 DLL
                            let mut non_system_dlls = Vec::new();
                            for full_path in &all_module_paths {
                                if let Some(ext) = Path::new(full_path).extension() {
                                    if ext.to_ascii_lowercase() == "dll" {
                                        if !is_system_path(full_path, &exclude_prefixes) {
                                            non_system_dlls.push(full_path.clone());
                                        }
                                    }
                                }
                            }

                            // ========== 输出 ==========
                            println!("\n{}", SEP);
                            println!("  【窗口信息】");
                            println!("{}", SEP);
                            println!("  软件名称 : {}", final_product_name);
                            println!("  窗口标题 : {}", title);
                            println!("  窗口类名 : {}", class);
                            println!("  进程 ID  : {}", pid);
                            println!("  当前进程路径 : {}", current_process_path);
                            if final_process_path != current_process_path {
                                println!("  父进程路径   : {}", final_process_path);
                            }
                            println!("{}", SUB_SEP);

                            if non_system_dlls.is_empty() {
                                println!("  [信息] 未发现任何加载的非系统 DLL（根据配置文件过滤）");
                            } else {
                                println!(
                                    "  【加载的非系统 DLL 列表】（共 {} 个）",
                                    non_system_dlls.len()
                                );
                                for (idx, dll_path) in non_system_dlls.iter().enumerate() {
                                    println!("    {}. {}", idx + 1, dll_path);
                                }
                            }
                            println!("{}", SEP);
                        } else {
                            println!("无法获取进程 ID");
                        }
                    } else {
                        println!("未找到窗口");
                    }
                } else {
                    println!("获取鼠标位置失败");
                }

                // 等待 F12 释放
                while (GetAsyncKeyState(0x7B) as u16) & 0x8000 != 0 {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
}