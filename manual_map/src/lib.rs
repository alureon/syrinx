use pelite::FileMap;
use pelite::pe64::{Pe, PeFile, imports::Import, exports::Export};
use winapi::shared::minwindef::LPVOID;
use winapi::um::winnt::{
    HANDLE,
    PROCESS_ALL_ACCESS,
    // MEM_RESERVE,
    // MEM_COMMIT,
    PAGE_READWRITE,
    PAGE_EXECUTE_READWRITE,
    PAGE_READONLY,
    PAGE_EXECUTE_READ,
    PAGE_NOACCESS,
    IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_REL_BASED_DIR64,
    THREAD_ALL_ACCESS,
    PCONTEXT,
    CONTEXT_ALL,
    SECTION_ALL_ACCESS,
    SEC_COMMIT,
    TOKEN_PRIVILEGES,
    SE_DEBUG_NAME,
    SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES
};
use winapi::um::handleapi::{
    CloseHandle,
    INVALID_HANDLE_VALUE
};
use winapi::um::processthreadsapi::{
    CreateRemoteThread,
    OpenProcess,
    SuspendThread,
    ResumeThread,
    OpenThread,
    GetThreadContext,
    SetThreadContext,
    GetProcessId,
    GetCurrentProcess,
    OpenProcessToken,
};
use winapi::um::wow64apiset::IsWow64Process;
use winapi::um::memoryapi::{
    // VirtualAllocEx,
    VirtualProtectEx,
    WriteProcessMemory,
    ReadProcessMemory
};
use winapi::um::errhandlingapi::GetLastError;
use winapi::um::libloaderapi::{LoadLibraryA, GetProcAddress};
use winapi::um::tlhelp32::{
    CreateToolhelp32Snapshot,
    Thread32First,
    Thread32Next,
    THREADENTRY32,
    TH32CS_SNAPTHREAD,
    TH32CS_SNAPMODULE,
    MODULEENTRY32,
    Module32First,
    Module32Next
};
use winapi::um::winbase::{
    InitializeContext,
    CREATE_SUSPENDED,
    LookupPrivilegeValueA,
};
use winapi::um::winuser::MAKEINTRESOURCEA;
use winapi::um::synchapi::Sleep;
use winapi::shared::ntdef::{
    ULONG,
    LARGE_INTEGER,
    NTSTATUS,
    PVOID,
    TRUE,
    FALSE,
    LUID
};
use winapi::shared::basetsd::SIZE_T;
use winapi::shared::ntstatus::STATUS_SUCCESS;
use winapi::um::securitybaseapi::AdjustTokenPrivileges;
use thiserror::Error;
use std::ffi::{CString, CStr};
use std::path::{Path, PathBuf};
use apiset::ApiSetNamespace;
use log::*;
use std::collections::HashMap;
use ntapi::ntobapi::{
    NtSetInformationObject,
    OBJECT_HANDLE_FLAG_INFORMATION,
    ObjectHandleFlagInformation
};
use ntapi::ntmmapi::{NtCreateSection, NtMapViewOfSection, ViewUnmap};
use ntapi::ntpsapi::{
    NtSetInformationThread,
    NtSetInformationProcess,
    ThreadHideFromDebugger,
    ProcessInstrumentationCallback,
    PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION
};
use ntapi::ntrtl::RtlAdjustPrivilege;
use ntapi::ntseapi::SE_DEBUG_PRIVILEGE;

extern {
    /// Size of the assembly stub `dll_main_trampoline`
    static DLL_MAIN_TRAMPOLINE_SIZE: u64;

    /// Offset into the trampoline for `IAT_ADDR`, used for overwriting this
    /// variable
    static IAT_ADDR_OFFSET: u64;

    /// Offset into the trampoline for `ORIG_TRANSLATE_MESSAGE_ADDR`, used for
    /// overwriting this variable
    static ORIG_TRANSLATE_MESSAGE_ADDR_OFFSET: u64;

    /// Offset into the trampoline for `DLL_ENTRY_POINT`, used for overwriting
    /// this variable in the trampoline stub
    static DLL_ENTRY_POINT_OFFSET: u64;

    /// Offset into the trampoline for `HAS_UNHOOKED`, used for checking if
    /// the IAT has been unhooked and we can fix protections
    static HAS_UNHOOKED_OFFSET: u64;

    /// The DllMain trampoline function, which will be copied into the target,
    /// and a thread will be created on it
    fn dll_main_trampoline(entry: u64);
}

/// Method that will be used to execute the code for the mapped module
pub enum ExecMethod {
    /// Just straight up create a remote thread in the target process
    CreateRemoteThread,

    /// Hijack a thread in the target process
    HijackThread,

    /// Hook a commonly used function via the IAT to redirect code flow to our
    /// module
    IatHook,

    /// Use an instrumentation callback to acquire code execution
    InstrumentationCallback
}

/// Error type for manual mapping PE files
#[derive(Error, Debug)]
pub enum ManualMapError {
    #[error("Failed to open process")]
    OpenProcess,

    #[error("IsWow64Process failed")]
    IsWow64Process,

    #[error("The target process is not supported for injection")]
    TargetNotSupported,

    #[error("PeLite error: {0}")]
    PeLite(#[from] pelite::Error),

    #[error("Failed to allocate memory in the target process")]
    AllocationFailed,

    #[error("Failed to write image into target process")]
    WriteFailed,

    #[error("Failed to read data from the target process")]
    ReadFailed,

    #[error("Failed changing page permissions in target process")]
    VirtualProtectEx,

    #[error("UTF-8 error: {0}")]
    Utf8Error(#[from] std::str::Utf8Error),

    #[error("Failed to create thread in the target process")]
    ThreadFail,

    #[error("Failed to enumerate threads")]
    ThreadEnumerate,

    #[error("Exported function was not found")]
    NoExport,

    #[error("An imported DLL could not be located on disk")]
    DllNotFound,

    #[error("Failed injection with NTSTATUS: {0:#X}")]
    NtStatus(NTSTATUS),

    #[error("failed, GetLastError: {0:#X}")]
    WinError(u32),

    #[error("The specified module {0} was not found loaded in the process")]
    ModuleNotFound(String),

    #[error("VirtualProtect failed at addr {0:#X}")]
    VirtualProtectFailed(u64),

    /// Due to restrictions with NtMapViewOfSection, the target binary to be 
    /// mapped MUST have a section alignment that is aligned with the system
    /// allocation granularity, which is 64K on most modern Windows sytems.
    ///
    /// This can be done by using the `/ALIGN:65536` linker flag
    #[error("Binary must have section alignnment of 64K")]
    InvalidSectionAlignment
}

/// Result type for manual mapping
pub type Result<T> = std::result::Result<T, ManualMapError>;

/// Manual mapper object, stores state
pub struct ManualMapper {
    /// Stores module name -> mapped base address
    mapped_modules: HashMap<String, usize>,

    /// The HANDLE to the target process
    handle: HANDLE,

    /// If thread hijacking is enabled or not
    exec_method: ExecMethod,
}

impl ManualMapper {
    /// Create a new manual mapper from a process ID
    pub fn from_proc_id(proc_id: u32) -> Result<Self> {
        // Attempt to open the process
        let handle = unsafe {
            OpenProcess(
                PROCESS_ALL_ACCESS,
                0,
                proc_id
            )
        };

        if handle == INVALID_HANDLE_VALUE {
            return Err(ManualMapError::OpenProcess);
        }

        Self::from_handle(handle)
    }

    /// Create a new manual mapper with a given handle
    pub fn from_handle(handle: HANDLE) -> Result<Self> {
        // Protect the process handle from being closed
        let status = unsafe {
            let mut handle_flag_info: OBJECT_HANDLE_FLAG_INFORMATION =
                std::mem::zeroed();
            handle_flag_info.Inherit = FALSE;
            handle_flag_info.ProtectFromClose = TRUE;
            NtSetInformationObject(
                handle,
                ObjectHandleFlagInformation,
                &mut handle_flag_info
                    as *mut OBJECT_HANDLE_FLAG_INFORMATION as *mut _,
                std::mem::size_of::<OBJECT_HANDLE_FLAG_INFORMATION>() as u32
            )
        };

        if status != STATUS_SUCCESS {
            return Err(ManualMapError::NtStatus(status));
        }

        // Check process is running under WOW64 (if it is, then the target is)
        // 32-bit, and that means we don't support mapping to it
        let mut wow64 = 0i32;
        if unsafe { IsWow64Process(handle, &mut wow64) } == 0 {
            return Err(ManualMapError::IsWow64Process);
        }

        // If the target is running under WOW64 we cannot inject to it, bail
        if wow64 != 0 {
            return Err(ManualMapError::TargetNotSupported);
        }

        Self::get_se_debug_privilege()?;

        /*
        let mut process_information =
            PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION::default();

        process_information.Version = 0;
        process_information.Reserved = 0;
        process_information.Callback = 0 as *mut _;

        let status = unsafe {
            NtSetInformationProcess(
                handle,
                ProcessInstrumentationCallback,
                &mut process_information
                    as *mut PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION
                    as *mut _,
                std::mem::size_of::<
                    PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION
                >() as u32
            )
        };

        if status != STATUS_SUCCESS {
            return Err(ManualMapError::NtStatus(status));
        }
        */

        Ok(Self {
            mapped_modules: HashMap::new(),
            handle,
            exec_method: ExecMethod::CreateRemoteThread,
        })
    }

    /// Attempt to get `SeDebugPrivilege` for the current process
    fn get_se_debug_privilege() -> Result<()> {
        unsafe {
            /*
            let mut token: HANDLE = INVALID_HANDLE_VALUE;
            let result = OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES,
                &mut token
            );
            println!("OpenProcessToken");
            if result == 0 {
                let last_error = GetLastError();
                return Err(ManualMapError::WinError(last_error));
            }

            let mut luid: LUID = std::mem::zeroed();
            let result = LookupPrivilegeValueA(
                std::ptr::null(),
                b"SeDebugPrivilege\0".as_ptr() as *const i8,
                &mut luid
            );
            println!("LookupPrivilegeValueA");
            if result == 0 {
                let last_error = GetLastError();
                return Err(ManualMapError::WinError(last_error));
            }

            let mut token_privileges: TOKEN_PRIVILEGES = std::mem::zeroed();
            token_privileges.PrivilegeCount = 1;
            token_privileges.Privileges[0].Luid = luid;
            token_privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

            let result = AdjustTokenPrivileges(
                token,
                0,
                &mut token_privileges,
                std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut()
            );
            println!("AdjustTokenPrivileges");
            if result == 0 {
                let last_error = GetLastError();
                return Err(ManualMapError::WinError(last_error));
            }
            */

            let mut se_debug_was_enabled = FALSE;
            let status = RtlAdjustPrivilege(
                SE_DEBUG_PRIVILEGE as u32,
                TRUE,
                FALSE,
                &mut se_debug_was_enabled
            );

            if status != STATUS_SUCCESS {
                return Err(ManualMapError::NtStatus(status));
            }
        }

        Ok(())
    }

    /// Set whether the manual mapper should use thread hijacking or not
    pub fn set_exec_method(&mut self, exec_method: ExecMethod) {
        self.exec_method = exec_method;
    }

    /// Injection method that involves hooking an IAT function in order to
    /// get code execution. Avoids hijacking or creating a new thread.
    ///
    /// Instead of reading the PE headers in order to find the IAT, if we're
    /// hooking something like ntdll, user32, we can just pull the address
    /// from our local process since its mapped in the same place in all 
    /// processes
    #[allow(unused)]
    fn hook_iat(
        &self,
        hook_addr: u64,
        trampoline_addr: u64
    ) -> Result<()> {
        let trampoline_buf = trampoline_addr.to_le_bytes();
        let mut bytes_written = 0;
        let result = unsafe {
            WriteProcessMemory(
                self.handle,
                hook_addr as *mut _,
                trampoline_buf.as_ptr() as *const _,
                trampoline_buf.len(),
                &mut bytes_written
            )
        };

        println!("Bytes written: {}", bytes_written);

        if result == 0 || bytes_written != trampoline_buf.len() {
            return Err(ManualMapError::WriteFailed);
        }

        Ok(())
    }

    /// Read an image in from the attached process, so we can parse it
    #[allow(unused)]
    fn read_image(&self, base: u64) -> Result<Vec<u8>> {
        let mut magic = [0u8; 2];
        self.read_mem(base, &mut magic)?;

        if magic == [0x4D, 0x5A] {
        }

        let mut pe_header_off = [0u8; 4];
        self.read_mem(base + 0x3C, &mut pe_header_off)?;
        let _pe_header = u32::from_le_bytes(pe_header_off);
        unimplemented!()
    }

    /// Hook the IAT function TranslateMessage
    fn hook_translate_message(
        &self,
        local_trampoline_addr: u64,
        target_trampoline_addr: u64,
        entry_point: u64
    ) -> Result<()> {
        // Get address of the TranslateMessage IAT
        let mod_base = self.get_module_base("ws2_32.dll")?;

        // let iat_fn_ptr_addr = mod_base as u64 + 0xa0830;
        let iat_fn_ptr_addr = mod_base as u64 + 0x44d80;
        // let iat_fn_ptr_addr = mod_base as u64 + 0x44ac0;
        // let iat_fn_ptr_addr = mod_base as u64 + 0x77398;
        trace!("IAT function pointer addr: {:#X}", iat_fn_ptr_addr);

        // Read the actual function address out of here
        let mut orig_fn_addr_bytes = [0u8; 8];
        self.read_mem(iat_fn_ptr_addr, &mut orig_fn_addr_bytes)?;
        trace!("Address of original function: {:#X}",
               u64::from_le_bytes(orig_fn_addr_bytes.clone()));

        // Write relevant values into the trampoline shellcode
        /*
        self.write_mem(
            unsafe { trampoline_addr + IAT_ADDR_OFFSET },
            &iat_fn_ptr_addr.to_le_bytes()
        )?;
        trace!("Wrote IAT function address to trampoline shellcode");

        self.write_mem(
            unsafe { trampoline_addr + ORIG_TRANSLATE_MESSAGE_ADDR_OFFSET },
            &orig_fn_addr_bytes
        )?;
        trace!("Wrote original function address to shellcode");

        self.write_mem(
            unsafe { trampoline_addr + DLL_ENTRY_POINT_OFFSET },
            &entry_point.to_le_bytes()
        )?;
        trace!("Wrote DLL entry point address to shellcode");
        */
        // NOTE: `DLL_MAIN_TRAMPOLINE_SIZE` must always be correct!
        // We should probably do this a better way
        unsafe {
            let local_trampoline = std::slice::from_raw_parts_mut(
                local_trampoline_addr as *mut u8,
                DLL_MAIN_TRAMPOLINE_SIZE as usize
            );

            let offset = IAT_ADDR_OFFSET as usize;
            local_trampoline[offset..offset+8]
                .copy_from_slice(&iat_fn_ptr_addr.to_le_bytes());
            trace!("Wrote IAT function address to trampoline shellcode");

            let offset = ORIG_TRANSLATE_MESSAGE_ADDR_OFFSET as usize;
            local_trampoline[offset..offset+8]
                .copy_from_slice(&orig_fn_addr_bytes);
            trace!("Wrote original function address to shellcode");

            let offset = DLL_ENTRY_POINT_OFFSET as usize;
            local_trampoline[offset..offset+8]
                .copy_from_slice(&entry_point.to_le_bytes());
            trace!("Wrote DLL entry point address to shellcode");
        }

        // Finally, we can actually patch the IAT to point to our desired
        // hook (I hope)

        let mut old_protect = 0;
        let result = unsafe {
            VirtualProtectEx(
                self.handle,
                iat_fn_ptr_addr as *mut _,
                8,
                PAGE_READWRITE,
                &mut old_protect
            )
        };

        if result == 0 {
            return Err(ManualMapError::VirtualProtectFailed(
                    iat_fn_ptr_addr));
        }

        let trampoline_addr_bytes = target_trampoline_addr.to_le_bytes();
        self.write_mem(iat_fn_ptr_addr, &trampoline_addr_bytes)?;
        trace!("Overwrote IAT function pointer address with shellcode");

        // Monitor for completion so we can fix protections
        loop {
            let mut iat_buf = [0u8; 8];

            self.read_mem(
                iat_fn_ptr_addr,
                &mut iat_buf
            )?;

            // If the shellcode restored the bytes, we can go ahead and fix
            // the protections! This saves us from using a flag and needing to
            // have our trampoline be writable.
            if iat_buf[..] == orig_fn_addr_bytes {
                break;
            }
        }

        let result = unsafe {
            VirtualProtectEx(
                self.handle,
                iat_fn_ptr_addr as *mut _,
                8,
                old_protect,
                &mut old_protect
            )
        };

        if result == 0 {
            trace!("VirtualProtect 2 failed");
            return Err(ManualMapError::VirtualProtectFailed(
                    iat_fn_ptr_addr));
        }

        Ok(())
    }

    /// Get the base address of a loaded module in the attached process
    fn get_module_base(&self, mod_name: &str) -> Result<u64> {
        let process_id = unsafe { GetProcessId(self.handle) };
        let snapshot = unsafe {
            CreateToolhelp32Snapshot(
                TH32CS_SNAPMODULE,
                process_id
            )
        };

        let mut module_entry: MODULEENTRY32 = unsafe { std::mem::zeroed() };
        module_entry.dwSize = std::mem::size_of::<MODULEENTRY32>() as u32;
        let mut result = unsafe { Module32First(snapshot, &mut module_entry) };
        loop {
            if result == 0 {
                break;
            }

            let mod_entry_name =
                unsafe { CStr::from_ptr(module_entry.szModule.as_ptr()) };
            trace!("{} == {}", mod_name, mod_entry_name.to_str().unwrap());
            if mod_name.to_lowercase() ==
                    mod_entry_name.to_str().unwrap().to_lowercase() {
                return Ok(module_entry.modBaseAddr as u64);
            }

            result = unsafe { Module32Next(snapshot, &mut module_entry) };
        }

        return Err(ManualMapError::ModuleNotFound(mod_name.to_string()));
    }

    /// Read memory from the attached process
    fn read_mem(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        // Read the actual function address out of here
        let mut bytes_read = 0;
        let result = unsafe {
            ReadProcessMemory(
                self.handle,
                addr as *const _,
                buf.as_mut_ptr() as *mut _,
                buf.len(),
                &mut bytes_read
            )
        };

        if result == 0 || bytes_read != buf.len() {
            let last_error = unsafe { GetLastError() };
            trace!("Read failed, last error: {}", last_error);
            return Err(ManualMapError::ReadFailed);
        }

        Ok(())
    }

    /// Write memory into the attached process
    fn write_mem(&self, addr: u64, buf: &[u8]) -> Result<()> {
        let mut bytes_written = 0;
        let result = unsafe {
            WriteProcessMemory(
                self.handle,
                addr as *mut _,
                buf.as_ptr() as *const _,
                buf.len(),
                &mut bytes_written
            )
        };

        if result == 0 || bytes_written != buf.len() {
            let last_error = unsafe { GetLastError() };
            trace!("Write memory error: {} ({:#X})", last_error, addr);
            return Err(ManualMapError::WriteFailed);
        }

        Ok(())
    }

    /// Map a module given its DLL name
    pub fn map_module(&mut self, dll_name: &str) -> Result<usize> {
        const WHITELISTED_MODULES: [&str; 4] = [
            "user32.dll",
            "ntdll.dll",
            "kernel32.dll",
            "kernelbase.dll"
        ];

        // Get the canonical DLL name, if it isn't already canonical
        let dll_name = Self::resolve_to_host(&dll_name, None)
            .unwrap_or(dll_name.to_string());

        // Check if we already have this cached, so we don't map it twice
        if let Some(res) = self.mapped_modules.get(&dll_name.to_lowercase()) {
            trace!("Module {} was cached", dll_name);
            return Ok(*res);
        }

        if WHITELISTED_MODULES.contains(&dll_name.to_lowercase().as_str()) {
            let dll_name_cstr = CString::new(dll_name.clone())
                .expect("Could not create CString");
            let base = unsafe {
                LoadLibraryA(
                    dll_name_cstr.as_ptr() as *const _
                )
            };
            return Ok(base as usize);
        }

        trace!("Module {} was not cached, loading", dll_name);

        // Resolve the path of the DLL
        let path = find_dll(&dll_name)
            .ok_or(ManualMapError::DllNotFound)?;

        // Open it as a PE file, and then map it!
        let file_map = FileMap::open(&path)
            .or(Err(ManualMapError::DllNotFound))?;
        trace!("Attempting to parse PE...");
        let pe = PeFile::from_bytes(&file_map)?;
        trace!("OK, PE parsed");
        let result = self.map_module_pe(&pe)?;

        self.mapped_modules.entry(dll_name.to_lowercase()).or_insert(result);
        Ok(result)
    }

    /// Map a module into the target process
    /// NOTE: This doesn't do caching, so if a module is already mapped into
    /// the process using this mapper, it will be re-mapped. If you want
    /// caching, use [`ManualMapper::map_module`].
    pub fn map_module_pe(&mut self, pe: &PeFile) -> Result<usize> {
        // Allocate some memory in the target process, try to get it at the
        // program's requested base address
        // NOTE: Not sure why we commented this out?
        /*
        let mut allocation = unsafe {
            VirtualAllocEx(
                self.handle, 
                pe.optional_header().ImageBase as *mut _,
                pe.optional_header().SizeOfImage as usize,
                // MEM_RESERVE | MEM_COMMIT,
                MEM_RESERVE,
                PAGE_EXECUTE_READWRITE
                // PAGE_READWRITE
            )
        };

        // If we couldn't allocate at the base address, just give us any
        // address, and we'll rebase
        if allocation == std::ptr::null_mut() {
            allocation = unsafe {
                VirtualAllocEx(
                    self.handle, 
                    std::ptr::null_mut(),
                    pe.optional_header().SizeOfImage as usize,
                    // MEM_RESERVE | MEM_COMMIT,
                    MEM_RESERVE,
                    PAGE_EXECUTE_READWRITE
                    // PAGE_READWRITE
                )
            };

            if allocation == std::ptr::null_mut() {
                // If we STILL couldn't allocate, then we failed to get an
                // allocation
                return Err(ManualMapError::AllocationFailed);
            }
        }

        trace!("Allocated memory for image at {:#X}", allocation as usize);
        */

        // Validate the PE section alignment to ensure it's aligned 64K
        if pe.optional_header().SectionAlignment & 0xffff != 0 {
            return Err(ManualMapError::InvalidSectionAlignment);
        }

        let allocation = pe.optional_header().ImageBase as PVOID;

        let mut image = vec![0u8; pe.optional_header().SizeOfImage as usize];

        // Write sections into image
        for section_header in pe.section_headers().image() {
            // Get underlying data of the section from the PE view
            let real_data = pe.get_section_bytes(section_header)?;

            let size = std::cmp::min(
                section_header.VirtualSize as usize,
                section_header.SizeOfRawData as usize
            );
            // let size = section_header.VirtualSize as usize;
            let virt_addr = section_header.VirtualAddress as usize;
            trace!("Image length: {}", image.len());
            trace!("Virt addr: {:#X}", virt_addr);
            trace!("Ending: {}", virt_addr+size);
            trace!("Length: {}", (virt_addr+size)-virt_addr);
            trace!("Real data size: {}", real_data.len());
            trace!("Size: {}", size);
            // assert!(real_data.len() <= size);
            image[virt_addr..virt_addr+size]
                .copy_from_slice(&real_data[..size]);
        }

        // Check if we need a rebase or not
        if pe.optional_header().ImageBase != (allocation as u64) {
            let image_base = pe.optional_header().ImageBase;
            // Do base relocation table fixups
            pe.base_relocs()?.for_each(|virt_addr, ty| {
                let ty = ty as u16;
                match ty {
                    IMAGE_REL_BASED_DIR64 => {
                        let virt_addr = virt_addr as usize;
                        let slice: [u8; 8] = image[virt_addr..virt_addr+8]
                            .try_into()
                            .expect("Could not convert to slice");
                        let value = (u64::from_le_bytes(slice) - image_base)
                            + allocation as u64;
                        image[virt_addr..virt_addr+8]
                            .copy_from_slice(&value.to_le_bytes());
                    }
                    _ => unimplemented!()
                }
            });
        }

        // Fix up imports
        self.resolve_imports(pe, &mut image)?;

        /*
        // Write the image into the target process
        let mut bytes_written: usize = 0;
        let result = unsafe {
            WriteProcessMemory(
                self.handle,
                allocation,
                image.as_ptr() as *const _,
                pe.optional_header().SizeOfImage as usize,
                &mut bytes_written
            )
        };

        if result == 0 {
            return Err(ManualMapError::WriteFailed);
        }
        */
        /*
        trace!("Mapping section at {:#X} now", allocation as u64);
        let mapped_addr = create_and_map_section(
            self.handle,
            &image,
            Some(allocation as u64),
            PAGE_EXECUTE_READ,
        )?;
        trace!("Mapped section at {:#X}", mapped_addr as u64);
        */

        // Instead of mapping the entire image, we map each PE section in
        // as a mapped section individually, this means we can ovoid having
        // any RWX memory mapped in at any given time
        for section_header in pe.section_headers().image() {
            // Create section permissions
            let characteristics = section_header.Characteristics;
            let read = characteristics & IMAGE_SCN_MEM_READ != 0;
            let write = characteristics & IMAGE_SCN_MEM_WRITE != 0;
            let execute = characteristics & IMAGE_SCN_MEM_EXECUTE != 0;

            let protection = match (read, write, execute) {
                // (true, true, true) => PAGE_EXECUTE_READWRITE,
                (true, true, true) => panic!("RWX section not allowed!"),
                (true, false, false) => PAGE_READONLY,
                (true, false, true) => PAGE_EXECUTE_READ,
                (false, false, false) => PAGE_NOACCESS,
                (true, true, false) => PAGE_READWRITE,
                _ => unimplemented!()
            };

            /*
            let section_size = std::cmp::min(
                section_header.VirtualSize as usize,
                section_header.SizeOfRawData as usize
            );
            */
            let section_size = section_header.VirtualSize as usize;
            let virt_addr = section_header.VirtualAddress as usize;

            // Grab the actual data for this section
            trace!("Attempting to map section at {:#X} ({})",
                   (allocation as usize + virt_addr), section_size);
            let mapped_addr = create_and_map_section(
                self.handle,
                &image[virt_addr..virt_addr+section_size],
                Some((allocation as usize + virt_addr) as u64),
                protection
            )?;
            trace!("Mapped section at {:#X}", mapped_addr.1 as u64);
        }

        // After writing the buffer into the target process, we'll fix up the
        // permissions for the sections accordingly
        if false {
            for section_header in pe.section_headers().image() {
                // Create section permissions
                let characteristics = section_header.Characteristics;
                let read = characteristics & IMAGE_SCN_MEM_READ != 0;
                let write = characteristics & IMAGE_SCN_MEM_WRITE != 0;
                let execute = characteristics & IMAGE_SCN_MEM_EXECUTE != 0;

                let protection = match (read, write, execute) {
                    (true, true, true) => PAGE_EXECUTE_READWRITE,
                    (true, false, false) => PAGE_READONLY,
                    (true, false, true) => PAGE_EXECUTE_READ,
                    (false, false, false) => PAGE_NOACCESS,
                    (true, true, false) => PAGE_READWRITE,
                    _ => unimplemented!()
                };

                let section_size = std::cmp::min(
                    section_header.VirtualSize as usize,
                    section_header.SizeOfRawData as usize
                );

                let mut old_protection: u32 = 0;

                let target_address = allocation as usize +
                    section_header.VirtualAddress as usize;

                trace!("Target: {:#X}", target_address);

                trace!("Setting memory protection for {:#X}-{:#X} to {}",
                       target_address, target_address + section_size,
                       protection);

                let result = unsafe {
                    VirtualProtectEx(
                        self.handle,
                        target_address as *mut _,
                        section_size,
                        protection,
                        &mut old_protection
                    )
                };

                if result == 0 {
                    let last_error = unsafe { GetLastError() };
                    error!("Failed changing page protections on section: {}",
                           last_error);
                }
            }
        }

        // Now create the thread to actually execute the entry point
        // Copy the trampoline into a local buffer
        let dll_main_trampoline_mem = unsafe {
            std::slice::from_raw_parts(
                dll_main_trampoline as *const u8,
                DLL_MAIN_TRAMPOLINE_SIZE as usize
            )
        };

        /*
        // Allocate memory for the trampoline
        // TODO: Maybe we ought to cache the address of the trampoline if we're
        // going to load multiple DLLs into the program
        let trampoline_addr = unsafe {
            VirtualAllocEx(
                self.handle,
                std::ptr::null_mut(),
                DLL_MAIN_TRAMPOLINE_SIZE as usize,
                MEM_RESERVE | MEM_COMMIT,
                // PAGE_READWRITE
                PAGE_EXECUTE_READ
            )
        };

        trace!("Allocated memory for trampoline at {:#X}",
                 trampoline_addr as usize);
        */

        // Now, since we can't have any RWX memory, we have to separate the
        // DllMain trampoline into two regions -- the executable part, and
        // the writable part

        let (local_trampoline_addr, target_trampoline_addr) =
            create_and_map_section(
                self.handle,
                dll_main_trampoline_mem,
                None,
                PAGE_EXECUTE_READ
                // PAGE_EXECUTE_READWRITE
            )?;
        trace!("Wrote trampoline at {:p}", target_trampoline_addr);

        /*
        trace!("Sleeping for 60s...");
        unsafe { Sleep(60000); }
        trace!("Slept for 60s...");
        */

        /*
        let mut bytes_written: usize = 0;
        unsafe {
            WriteProcessMemory(
                self.handle,
                trampoline_addr,
                dll_main_trampoline_mem.as_ptr() as *const _,
                dll_main_trampoline_mem.len(),
                &mut bytes_written
            );
        }
        */

        /*
        // Make it executable
        let mut old_protection: u32 = 0;
        let result = unsafe {
            VirtualProtectEx(
                self.handle,
                trampoline_addr,
                DLL_MAIN_TRAMPOLINE_SIZE as usize,
                // PAGE_EXECUTE_READWRITE,
                PAGE_EXECUTE_READ,
                &mut old_protection
            )
        };

        if result == 0 {
            let last_error = unsafe { GetLastError() };
            trace!("Failed changing page protections on trampoline: {}",
                   last_error);
            return Err(ManualMapError::VirtualProtectEx);
        }
        */
        /*
        for _ in 0..16 {
            // Make it executable
            let mut old_protection: u32 = 0;
            let result = unsafe {
                VirtualProtectEx(
                    self.handle,
                    trampoline_addr,
                    DLL_MAIN_TRAMPOLINE_SIZE as usize,
                    // PAGE_EXECUTE_READWRITE,
                    PAGE_EXECUTE_READ,
                    &mut old_protection
                )
            };

            if result == 0 {
                let last_error = unsafe { GetLastError() };
                trace!("Failed changing page protections on trampoline: {}",
                       last_error);
                return Err(ManualMapError::VirtualProtectEx);
            }

            unsafe { Sleep(1000); }
        }
        */

        // Call it!
        let entry_point: usize = allocation as usize +
            pe.optional_header().AddressOfEntryPoint as usize;
        trace!("Entry point target address:: {:#X}", entry_point);

        type ThreadEntry = extern "system" fn(LPVOID) -> u32;

        trace!("WADF");

        trace!("Module entry is at: {:#X}", entry_point);

        // NOTE: TEMP RETURN
        // return Ok(allocation as usize);

        // NOTE: There are some potential issues with DLL hijacking if we're
        // mapping something that has imports from foreign DLLs, since we'll
        // have to execute their entrypoints too. We could end up interrupting
        // if we hijack the same thread.
        match self.exec_method {
            ExecMethod::CreateRemoteThread => {
                println!("Calling CRT");
                let mut thread_id = 0u32;
                let entry = unsafe {
                    *(&target_trampoline_addr as *const _ as *const ThreadEntry)
                };
                let result = unsafe {
                    CreateRemoteThread(
                        self.handle,
                        std::ptr::null_mut(),
                        0,
                        Some(entry),
                        entry_point as *mut _,
                        CREATE_SUSPENDED,
                        // 0,
                        &mut thread_id
                    )
                };

                println!("CreateRemoteThread result: {:p}", result);

                if result == std::ptr::null_mut() {
                    return Err(ManualMapError::ThreadFail);
                }

                println!("Created thread with ID {} ({:#X})",
                    thread_id, thread_id);
            }
            ExecMethod::HijackThread => {
                println!("Hijacking thread");
                // Get the process ID from the handle
                let target_proc_id = unsafe { GetProcessId(self.handle) };
                hijack_thread(
                    target_proc_id,
                    target_trampoline_addr as u64,
                    Some(entry_point as u64)
                )?;
            }
            ExecMethod::IatHook => {
                trace!("Attempting to hook NtUserTranslateMessage");
                self.hook_translate_message(
                    local_trampoline_addr as u64,
                    target_trampoline_addr as u64,
                    entry_point as u64
                )?;
            }
            ExecMethod::InstrumentationCallback => {
                trace!("Attempting to gain code execution via an \
                        instrumentation callback");
            }
        }

        Ok(allocation as usize)
    }

    /// Set an instrumentation callback for the attached process
    #[allow(unused)]
    fn set_instrumentation_callback(&self, address: u64) -> Result<()> {
        let mut process_information =
            PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION::default();

        process_information.Version = 0;
        process_information.Reserved = 0;
        process_information.Callback = address as *mut _;

        let status = unsafe {
            NtSetInformationProcess(
                self.handle,
                ProcessInstrumentationCallback,
                &mut process_information
                    as *mut PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION
                    as *mut _,
                std::mem::size_of::<
                    PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION
                >() as u32
            )
        };

        if status != STATUS_SUCCESS {
            return Err(ManualMapError::NtStatus(status));
        }

        Ok(())
    }

    /// Helper function for calling [`apiset::ApiSetNamespace::resolve_to_host`]
    fn resolve_to_host(
        api_to_resolve: &str,
        parent_name: Option<&str>
    ) -> Option<String> {
        let api_set = unsafe { ApiSetNamespace::from_current_peb() };
        api_set.resolve_to_host(api_to_resolve, parent_name)
    }

    /// Resolve a forwarded export to its final destination
    fn forward_export(
        &self,
        dll_name: String,
        export: &Export
    ) -> Result<(String, u32)> {
        match export {
            Export::Symbol(rva) => Ok((dll_name, **rva)),
            Export::Forward(forward) => {
                let forward = forward.to_string();
                let (dll_name_fwd, export_name) = forward.split_once(".")
                    .ok_or(ManualMapError::NoExport)?;
                trace!("Forwarded to: {}", forward);

                let mut dll_name_fwd = dll_name_fwd.to_string();
                if !dll_name_fwd.ends_with(".dll") {
                    dll_name_fwd.push_str(".dll"); // a
                }


                // Get the PE file for this DLL if we can find it
                // not sure if we have to canonicalize it but we'll do it
                // anyways
                let dll_name_fwd = Self::resolve_to_host(&dll_name_fwd, None)
                    .unwrap_or(dll_name_fwd.to_string());
                let path = find_dll(&dll_name_fwd)
                    .ok_or(ManualMapError::DllNotFound)?;
                trace!("Gagagaga: {}", dll_name_fwd);
                let file_map = FileMap::open(&path)
                    .or(Err(ManualMapError::DllNotFound))?;
                let pe = PeFile::from_bytes(&file_map)?;
                trace!("Gogogogo");
                
                let forwarded_export = pe.exports()?
                    .by()?
                    .name_linear(export_name)?;

                trace!("Gegegegegee!");
                
                let fwd = self.forward_export(
                    dll_name_fwd.to_string(),
                    &forwarded_export
                )?;

                Ok(fwd)
            }
        }
    }

    /// Resolve imports for the given PE file and patch the provided buffer
    /// accordingly
    fn resolve_imports(
        &mut self,
        pe: &PeFile,
        buffer: &mut [u8]
    ) -> Result<()> {
        /// Whitelisted modules don't need to be loaded into the process,
        /// because they're automatically loaded into every single Windows
        /// process' address space, at the same address, therefore we can just
        /// use `LoadLibraryA` and `GetProcAddress` in our own address space to
        /// pull the addresses of the routines
        const WHITELISTED_MODULES: [&str; 4] = [
            "user32.dll",
            "ntdll.dll",
            "kernel32.dll",
            "kernelbase.dll"
        ];

        let imports = pe.imports()?;
        for desc in imports.iter() {
            trace!("{:?}", desc);
            let dll_name = desc.dll_name()?;
            let dll_name = dll_name.to_str()?.to_string();
            let dll_name = Self::resolve_to_host(&dll_name, None)
                .unwrap_or(dll_name);

            // let dll_name_str = dll_name.to_str()?.to_lowercase();
            if WHITELISTED_MODULES.contains(&dll_name.to_lowercase().as_str()) {
                trace!("Whitelisted DLL name: {}", dll_name);
                let dll_name_cstr = CString::new(dll_name.clone())
                    .expect("Could not create CString");
                let lib = unsafe {
                    LoadLibraryA(
                        dll_name_cstr.as_ptr() as *const _
                    )
                };

                if lib == std::ptr::null_mut() {
                    return Err(ManualMapError::DllNotFound);
                }

                let first_thunk = desc.image().FirstThunk;

                for (idx, import) in desc.int()?.enumerate() {
                    let target = match import {
                        Ok(Import::ByName { hint: _, name }) => {
                            trace!("Importing {}::{}", dll_name, name);
                            (unsafe {
                                GetProcAddress(
                                    lib,
                                    name.as_ptr() as *const _
                                )
                            } as u64)
                        }
                        Ok(Import::ByOrdinal { ord }) => {
                            trace!("Importing {}::{}", dll_name, ord);
                            (unsafe {
                                GetProcAddress(
                                    lib,
                                    MAKEINTRESOURCEA(ord)
                                )
                            } as u64)
                        }
                        _ => unimplemented!()
                    };

                    if target != 0 {
                        let patch = (first_thunk + (8 * idx as u32)) as usize;
                        trace!("Patching at {:#X} {:#X}", 0x180000000 + patch,
                                 target);
                        buffer[patch..patch+8]
                            .copy_from_slice(&target.to_le_bytes());
                    } else {
                        trace!("Warning: could not find export {}::{:?}",
                                 dll_name, import);
                    }
                }
            } else {
                trace!("Unwhitelisted DLL name: {}", dll_name);

                let path = find_dll(&dll_name)
                    .ok_or(ManualMapError::DllNotFound)?;
                if let Ok(file_map) = FileMap::open(&path) {
                    let pe = PeFile::from_bytes(&file_map)?;
                    trace!("Mapping DLL: {}", dll_name);
                    // TODO: Add a cache that caches the bases of our mapped
                    // modules so that we don't map a module twice. This can
                    // happen when we map multiple modules recursively that also
                    // depend on the same module.
                    // let base = self.map_module(&dll_name)?;

                    let first_thunk = desc.image().FirstThunk;

                    /*
                    for (idx, import) in desc.int()?.enumerate() {
                        let target = match import {
                            Ok(Import::ByName { hint: _, name }) => {
                                let rva = pe.exports()?
                                    .by()?
                                    .name(name.to_str()?)?
                                    .symbol()
                                    .ok_or(ManualMapError::NoExport)?;
                                base + rva as usize
                            }
                            Ok(Import::ByOrdinal { ord }) => {
                                let rva = pe.exports()?
                                    .by()?
                                    .ordinal(ord)?
                                    .symbol()
                                    .ok_or(ManualMapError::NoExport)?;
                                base + rva as usize
                            },
                            Err(_) => { return Err(ManualMapError::NoExport); }
                        };

                        let patch = (first_thunk + (8 * idx as u32)) as usize;
                        buffer[patch..patch+8]
                            .copy_from_slice(&target.to_le_bytes());
                    }
                    */

                    for (idx, import) in desc.int()?.enumerate() {
                        let target = match import {
                            Ok(Import::ByName { hint: _, name }) => {
                                trace!("Getting export {}", name);
                                let export = pe.exports()?
                                    .by()?
                                    .name(name.to_str()?)?;
                                trace!("Got export {}", name);

                                let (fwd_dll_name, rva) = self.forward_export(
                                    dll_name.to_string(),
                                    &export
                                )?;

                                trace!("Got fwd");

                                // Not necessarily the previous mapped module,
                                // so we re-map it here
                                let mapped = self.map_module(&fwd_dll_name)?;

                                mapped + rva as usize
                            }
                            Ok(Import::ByOrdinal { ord }) => {
                                let export = pe.exports()?
                                    .by()?
                                    .ordinal(ord)?;

                                let (fwd_dll_name, rva) = self.forward_export(
                                    dll_name.to_string(),
                                    &export
                                )?;

                                // Not necessarily the previous mapped module,
                                // so we re-map it here
                                let mapped = self.map_module(&fwd_dll_name)?;

                                mapped + rva as usize
                            },
                            Err(_) => { return Err(ManualMapError::NoExport); }
                        };

                        let patch = (first_thunk + (8 * idx as u32)) as usize;
                        buffer[patch..patch+8]
                            .copy_from_slice(&target.to_le_bytes());
                    }
                } else {
                    return Err(ManualMapError::DllNotFound);
                }
            }
            trace!("Done with DLL name: {}", dll_name);
        }
        Ok(())
    }
}

impl Drop for ManualMapper {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.handle); }
    }
}

/// Search through paths to find the given DLL
fn find_dll(dll_name: &str) -> Option<PathBuf> {
    const PATHS: [&str; 1] = [ "C:\\Windows\\System32" ];

    for path in PATHS {
        let path = Path::new(path).join(dll_name);
        if path.exists() {
            return Some(path.to_path_buf());
        }
    }

    None
}

/// Hijack a thread in the process and use it to spawn our entry point
fn hijack_thread(
    proc_id: u32,
    entry: u64,
    param: Option<u64>
) -> Result<()> {
    // Enumerate threads running in the process
    let snapshot = unsafe {
        CreateToolhelp32Snapshot(
            TH32CS_SNAPTHREAD,
            proc_id
        )
    };

    // Grab the first thread we find
    let mut te: THREADENTRY32 = unsafe { std::mem::zeroed() };
    te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    let mut result = unsafe { Thread32First(snapshot, &mut te) };

    let mut thread_ids = Vec::new();

    loop {
        if result == 0 {
            // return Err(ManualMapError::ThreadEnumerate);
            break;
        }

        if te.th32OwnerProcessID == proc_id {
            thread_ids.push(te.th32ThreadID);
        }

        result = unsafe { Thread32Next(snapshot, &mut te) };
    }

    #[allow(unused)]
    fn for_all_threads<F: Fn(HANDLE)>(threads: &Vec<u32>, cb: F) {
        for tid in threads {
            let hnd = unsafe { OpenThread(THREAD_ALL_ACCESS, 0, *tid) };
            println!("Thread {} result {:p}", *tid, hnd);
            if hnd == std::ptr::null_mut() {
                continue;
            }
            cb(hnd);
            unsafe { CloseHandle(hnd); }
        }
    }

    // Suspend all threads in the process to prevent them from detecting our
    // hijack of this thread
    // for_all_threads(&thread_ids, |hnd| unsafe { SuspendThread(hnd); });

    let target_thread_id = thread_ids.get(3)
        .ok_or(ManualMapError::ThreadEnumerate)?;
    println!("Hijacking thread ID: {}", target_thread_id);
    // println!("Hijacking thread ID: {}", te.th32ThreadID);

    // We've got a thread now, let's hijack it!
    let thread = unsafe {
        OpenThread(
            THREAD_ALL_ACCESS,
            0,
            *target_thread_id
        )
    };

    if thread == std::ptr::null_mut() {
        panic!("Could not get thread");
    }

    if false {
        // Hide thread from debugger, if this will do anything idk
        let status = unsafe {
            NtSetInformationThread(
                thread,
                ThreadHideFromDebugger,
                std::ptr::null_mut(),
                0
            )
        };

        if status != STATUS_SUCCESS {
            panic!("Could not set ThreadHideFromDebugger");
        }
    }

    // Hijack it
    let mut context_length: u32 = 0;
    unsafe {
        InitializeContext(
            std::ptr::null_mut(),
            CONTEXT_ALL,
            std::ptr::null_mut(),
            &mut context_length
        );
    }

    trace!("Context required length: {}", context_length);

    // Allocate the context buffer
    let mut buffer = vec![0u8; context_length as usize];
    let mut context_ptr: PCONTEXT = std::ptr::null_mut();
    unsafe {
        InitializeContext(
            buffer.as_mut_ptr() as *mut _,
            CONTEXT_ALL,
            &mut context_ptr,
            &mut context_length
        );
    }

    if context_ptr == std::ptr::null_mut() {
        let last_error = unsafe { GetLastError() };
        panic!("Context was NULL: {}", last_error);
    }

    unsafe {
        let prev_suspend_count = SuspendThread(thread);
        println!("Suspended, previous suspend count: {}", prev_suspend_count);

        let result = GetThreadContext(thread, context_ptr);
        println!("GetThreadContext result is: {:#X}", result);

        // Necessary or it won't set the full context
        (*context_ptr).ContextFlags = CONTEXT_ALL;

        // Modify the context
        // NOTE: On 64-bit, apparently we can ONLY set non-volatile registers.
        (*context_ptr).Rip = entry;
        println!("Trampoline is at {:p}", entry as *const ());

        // Sentinel value so that the trampoline knows we're running in hijack
        // mode
        (*context_ptr).Rsi = 0x1333337;

        println!("RIP: {:#X}", (*context_ptr).Rip);
        println!("RAX: {:#X}", (*context_ptr).Rax);
        println!("RBX: {:#X}", (*context_ptr).Rbx);

        if let Some(param) = param {
            (*context_ptr).Rbx = param;
            println!("Setting custom param: {:p}", param as *const ());
        }

        // Update the context and resume the thread
        let result = SetThreadContext(thread, context_ptr);
        println!("SetThreadContext result is: {:#X}", result);

        // Sleep so the APC for SetThreadContext can complete
        Sleep(1000);

        let result = GetThreadContext(thread, context_ptr);
        println!("GetThreadContext result is: {:#X}", result);
        println!("RIP after stc: {:#X}", (*context_ptr).Rip);

        loop {
            let prev_suspend_count = ResumeThread(thread);
            println!("Resuming thread, prev suspend ctr: {}",
                     prev_suspend_count);
            /*
            if prev_suspend_count <= 1 {
                break;
            }
            */
            if prev_suspend_count == 0 {
                break;
            }
        }
        /*
        let prev_suspend_count = ResumeThread(thread);
        println!("Resumed, previous suspend count: {}", prev_suspend_count);
        */
        // println!("Not resuming thread");

        /*
        Sleep(10000);
        let prev_suspend_count = SuspendThread(thread);
        println!("Suspended, previous suspend count: {}", prev_suspend_count);
        ResumeThread(thread);
        */

        println!("OKOKOK");
        Sleep(1000);
    }

    // for_all_threads(&thread_ids, |hnd| unsafe { ResumeThread(hnd); });

    Ok(())
}

/// Create a section, write data to it, then map it into the target process
fn create_and_map_section(
    target_process: HANDLE,
    data: &[u8],
    base_addr: Option<u64>,
    permissions: u32
) -> Result<(PVOID, PVOID)> {
    // First, we'll actually create the section
    let mut section_max_size: LARGE_INTEGER = unsafe { std::mem::zeroed() };
    unsafe { *section_max_size.QuadPart_mut() = data.len() as i64; }

    let mut section_handle: HANDLE = std::ptr::null_mut();
    let status = unsafe {
        NtCreateSection(
            &mut section_handle,
            SECTION_ALL_ACCESS,
            std::ptr::null_mut(),
            &mut section_max_size,
            PAGE_EXECUTE_READWRITE,
            SEC_COMMIT,
            std::ptr::null_mut()
        )
    };

    if status != STATUS_SUCCESS {
        return Err(ManualMapError::NtStatus(status));
    }

    trace!("Mapping section into local process...");

    // Next, we'll map it locally into our process so we're able to set its
    // contents
    let mut local_base_address: PVOID = std::ptr::null_mut();
    let mut section_offset: LARGE_INTEGER = unsafe { std::mem::zeroed() };
    let mut view_size: SIZE_T = 0;
    let status = unsafe {
        NtMapViewOfSection(
            section_handle,
            GetCurrentProcess(),
            &mut local_base_address,
            0,
            data.len(),
            &mut section_offset,
            &mut view_size,
            ViewUnmap,
            0,
            PAGE_READWRITE
        )
    };

    if status != STATUS_SUCCESS {
        return Err(ManualMapError::NtStatus(status));
    }
    
    // Write memory to it
    let memory = unsafe {
        std::slice::from_raw_parts_mut(
            local_base_address as *mut u8,
            data.len()
        )
    };
    memory.copy_from_slice(&data);

    // NOTE: Should I unmap it from the local process here?

    // Prevents modification of the section permissions after mapping
    const SEC_NO_CHANGE: ULONG = 0x00400000;

    trace!("Mapping section into target process....");

    // Finally, we'll map the section into the target process
    let mut target_base_address: PVOID = if let Some(base) = base_addr {
        base as PVOID
    } else {
        std::ptr::null_mut()
    };
    // let mut base_address: PVOID = std::ptr::null_mut();
    let mut section_offset: LARGE_INTEGER = unsafe { std::mem::zeroed() };
    let mut view_size: SIZE_T = 0;
    let status = unsafe {
        NtMapViewOfSection(
            section_handle,
            target_process,
            &mut target_base_address,
            0,
            data.len(),
            &mut section_offset,
            &mut view_size,
            ViewUnmap,
            // SEC_NO_CHANGE,
            0,
            permissions
        )
    };
    trace!("Mapped w/ view size: {}, offset: {}", view_size,
           unsafe { section_offset.QuadPart() });

    if status != STATUS_SUCCESS {
        return Err(ManualMapError::NtStatus(status));
    }

    Ok((local_base_address, target_base_address))
}

// This defines the trampoline which will be injected into the target to allow
// executing the entrrypoint of our injected DLL
/*
std::arch::global_asm!("
.globl dll_main_trampoline
dll_main_trampoline:
// lea rax, [rip+VAL]
// mov byte ptr [rip+VAL], 1
nop
sub rsp, 0x28
cmp rsi, 0x1333337
je hijack_mode // This is encoded relative, verified

mov rax, rcx // Move the target function address into RAX
jmp cont // This is encoded relative, verified

hijack_mode:
mov rax, rbx // Move the target function address into RAX (rbx cuz threadhijack)

cont:
mov rcx, 0 // hinstDLL:   NULL (for now)
mov rdx, 1 // Reason:     1    (DLL_PROCESS_ATTACH)
mov r8, 0  // lpReserved: NULL
call rax
add rsp, 0x28
ret

VAL:
.byte 0

dll_main_trampoline_end:

.globl DLL_MAIN_TRAMPOLINE_SIZE
DLL_MAIN_TRAMPOLINE_SIZE:
.8byte (dll_main_trampoline_end - dll_main_trampoline)
");
*/
std::arch::global_asm!("
.globl dll_main_trampoline
dll_main_trampoline:
// jmp dll_main_trampoline
// jmp [rip+ORIG_TRANSLATE_MESSAGE_ADDR]
// Backup regs
push rsp
push rax
push rbx
push rcx
push rdx
push rbp
push rsi
push rdi
push r8
push r9
push r10
push r11
push r12
push r13
push r14
push r15
pushfq

// Fix patch (unhook the IAT), we want to do this as soon as possible!
mov rax, [rip+IAT_ADDR]
mov r9, [rip+ORIG_TRANSLATE_MESSAGE_ADDR]
mov [rax], r9

// This lets the injector know it can fix the page permissions for the IAT
// that we just unhooked
// mov byte ptr [rip+HAS_UNHOOKED], 1

// Adjust the stack
sub rsp, 0x4d0

// Align the stack
and rsp, ~0xf

// Call the DllMain for our mapped module
mov rax, [rip+DLL_ENTRY_POINT]
mov rcx, 0 // hinstDLL:   NULL (for now)
mov rdx, 1 // Reason:     1    (DLL_PROCESS_ATTACH)
mov r8, 0  // lpReserved: NULL
call rax

add rsp, 0x4d0

// Restore regs (will readjust stack for us)
popfq
pop r15
pop r14
pop r13
pop r12
pop r11
pop r10
pop r9
pop r8
pop rdi
pop rsi
pop rbp
pop rdx
pop rcx
pop rbx
pop rax
pop rsp
jmp [rip+ORIG_TRANSLATE_MESSAGE_ADDR]

HAS_UNHOOKED:
.byte 0

ORIG_TRANSLATE_MESSAGE_ADDR:
.8byte 0

IAT_ADDR:
.8byte 0

DLL_ENTRY_POINT:
.8byte 0

dll_main_trampoline_end:

.globl DLL_MAIN_TRAMPOLINE_SIZE
DLL_MAIN_TRAMPOLINE_SIZE:
.8byte (dll_main_trampoline_end - dll_main_trampoline)

.globl ORIG_TRANSLATE_MESSAGE_ADDR_OFFSET
ORIG_TRANSLATE_MESSAGE_ADDR_OFFSET:
.8byte (ORIG_TRANSLATE_MESSAGE_ADDR - dll_main_trampoline)

.globl IAT_ADDR_OFFSET
IAT_ADDR_OFFSET:
.8byte (IAT_ADDR - dll_main_trampoline)

.globl DLL_ENTRY_POINT_OFFSET
DLL_ENTRY_POINT_OFFSET:
.8byte (DLL_ENTRY_POINT - dll_main_trampoline)

.globl HAS_UNHOOKED_OFFSET
HAS_UNHOOKED_OFFSET:
.8byte (HAS_UNHOOKED - dll_main_trampoline)
");

