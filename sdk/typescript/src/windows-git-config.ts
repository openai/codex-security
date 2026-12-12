// Each invocation gets fresh endpoints, including nested hook dispatches.
export function snapshotConfigBytes(files: string[], prefix: string): Buffer[] {
  // A blank line keeps the writer connected until Git finishes probing the
  // pipe's attributes or reading the otherwise empty configuration.
  return files.map((text) =>
    Buffer.from(text.replaceAll("\0", prefix) || "\n", "latin1"),
  );
}

// Runs in an isolated interpreter under the native Windows sandbox account.
// Invoked without arguments by the coordinator to identify its own token.
export const windowsGitConfigServer = String.raw`
import _winapi
import base64
import ctypes as c
import json
import msvcrt
import os
import subprocess
import sys
import threading
from ctypes.wintypes import DWORD, HANDLE, LPCWSTR

kernel = c.WinDLL("kernel32", use_last_error=True)
security = c.WinDLL("advapi32", use_last_error=True)
nt = c.WinDLL("ntdll")
ptr = c.c_void_p
callback_type = c.WINFUNCTYPE(None, ptr, ptr, ptr, DWORD)


def bind(dll, name, *args, result=DWORD):
    f = getattr(dll, name)
    f.argtypes = args
    f.restype = result
    return f


open_token = bind(security, "OpenProcessToken", HANDLE, DWORD, ptr)
get_token_info = bind(security, "GetTokenInformation", HANDLE, DWORD, ptr, DWORD, ptr)
sid_size = bind(security, "GetLengthSid", ptr)
convert_sddl = bind(security, "ConvertStringSecurityDescriptorToSecurityDescriptorW", LPCWSTR, DWORD, ptr, ptr)
local_free = bind(kernel, "LocalFree", ptr, result=ptr)
create_job = bind(kernel, "CreateJobObjectW", ptr, LPCWSTR, result=HANDLE)
assign_job = bind(kernel, "AssignProcessToJobObject", HANDLE, HANDLE)
in_job = bind(kernel, "IsProcessInJob", HANDLE, HANDLE, ptr)
get_client_pid = bind(kernel, "GetNamedPipeClientProcessId", HANDLE, ptr)
flush = bind(kernel, "FlushFileBuffers", HANDLE)
disconnect = bind(kernel, "DisconnectNamedPipe", HANDLE)
new_wait = bind(kernel, "CreateThreadpoolWait", callback_type, ptr, ptr, result=ptr)
set_wait = bind(kernel, "SetThreadpoolWait", ptr, HANDLE, ptr, result=None)
long_call = bind(kernel, "CallbackMayRunLong", ptr)
query = bind(nt, "NtQueryInformationFile", HANDLE, ptr, ptr, DWORD, DWORD)


def checked(value):
    if not value:
        raise c.WinError(c.get_last_error())
    return value


process = _winapi.GetCurrentProcess()


def user_sid():
    token = HANDLE()
    checked(open_token(process, 8, c.byref(token)))  # TOKEN_QUERY
    try:
        size = DWORD()
        get_token_info(token, 1, None, 0, c.byref(size))  # TokenUser
        user = c.create_string_buffer(size.value)
        checked(get_token_info(token, 1, user, len(user), c.byref(size)))
        sid = ptr.from_buffer(user)
        return c.string_at(sid, checked(sid_size(sid))).hex()
    finally:
        _winapi.CloseHandle(token.value)


class Attributes(c.Structure):
    _fields_ = [("size", DWORD), ("descriptor", ptr), ("inherit", DWORD)]


def create_git_job():
    # OWNER RIGHTS removes the shared account's implicit WRITE_DAC. Retain
    # only JOB_OBJECT_QUERY after assigning this process and its descendants.
    descriptor = ptr()
    checked(convert_sddl("D:P(A;;0x4;;;OW)", 1, c.byref(descriptor), None))
    try:
        attributes = Attributes(c.sizeof(Attributes), descriptor, False)
        job = checked(create_job(c.byref(attributes), None))
    finally:
        local_free(descriptor)
    try:
        checked(assign_job(job, process))
        return _winapi.DuplicateHandle(process, job, process, 4, False, 0)
    finally:
        _winapi.CloseHandle(job)


def allowed(pipe):
    pid = DWORD()
    member = DWORD()
    if not get_client_pid(pipe, c.byref(pid)):
        return False
    try:
        client = _winapi.OpenProcess(0x1000, False, pid.value)  # QUERY_LIMITED_INFORMATION
    except OSError:
        return False
    try:
        return in_job(client, git_job, c.byref(member)) and member.value
    finally:
        _winapi.CloseHandle(client)


def require_spare(handles, rearmed=None):
    status = (ptr * 2)()  # IO_STATUS_BLOCK
    info = (DWORD * 10)()  # FILE_PIPE_LOCAL_INFORMATION
    for handle in handles:
        if handle != rearmed:
            error = query(handle, status, info, c.sizeof(info), 24)
            if error:
                raise OSError(f"cannot inspect listener (NTSTATUS {error:#x})")
            if info[8] == 2:  # NamedPipeState == FILE_PIPE_LISTENING_STATE
                return
    raise OSError("concurrent readers exhausted the pipe listeners")


mutex = threading.Lock()
pending = {}
groups = []
failure = None


def listen(pipe, wait, handles, data):
    while True:
        try:
            operation = _winapi.ConnectNamedPipe(pipe, overlapped=True)
            break
        except OSError as error:
            if error.winerror != 232:  # ERROR_NO_DATA: probe connected and closed
                raise
            disconnect(pipe)
            require_spare(handles, pipe)
    pending[pipe] = (operation, handles, data)
    set_wait(wait, operation.event, None)


@callback_type
def connected(instance, pipe, wait, result):
    global failure
    error_seen = None
    try:
        operation, handles, data = pending[pipe]
        operation.GetOverlappedResult(True)
        if allowed(pipe):
            long_call(instance)
            write, _ = _winapi.WriteFile(pipe, data, overlapped=True)
            written, error = write.GetOverlappedResult(True)
            if error:
                raise c.WinError(error)
            if written != len(data):
                raise OSError("incomplete Git configuration write")
            checked(flush(pipe))
    except OSError as error:
        if error.winerror not in (109, 232, 233):  # Git closes access probes early
            error_seen = error
    except BaseException as error:
        error_seen = error
    with mutex:
        try:
            disconnect(pipe)
            listen(pipe, wait, handles, data)
            # A different instance must still be listening after each rearm.
            # Git can silently skip a config when all its instances are busy.
            require_spare(handles, pipe)
        except BaseException as error:
            error_seen = error
        failure = failure or error_seen


def serve(path, data):
    path = path.replace("/", "\\")
    handles = []
    # Claim all instances before exposing the endpoint. The first must create
    # a new name and the remaining handles fill its fixed instance limit.
    for i in range(32):
        flags = 3 | 0x40000000 | (0x80000 if i == 0 else 0)
        pipe = _winapi.CreateNamedPipe(path, flags, 8, 32, 0, 0, 0, 0)
        handles.append(pipe)
    groups.append(handles)
    for pipe in handles:
        wait = checked(new_wait(connected, pipe, None))
        listen(pipe, wait, handles, data)


def run():
    global git_job
    sid = user_sid()
    if len(sys.argv) == 1:
        print(sid, flush=True)
        return 0
    # Read exactly the coordinator's projection, leaving Git input on fd 0.
    msvcrt.setmode(0, os.O_BINARY)
    remaining = int(sys.argv[1])
    frame = bytearray()
    while remaining:
        chunk = os.read(0, min(remaining, 65536))
        if not chunk:
            raise EOFError("incomplete Git configuration frame")
        frame += chunk
        remaining -= len(chunk)
    projection = json.loads(frame)
    if sid != projection["coordinator"]:
        git_job = create_git_job()
        for i, encoded in enumerate(projection["files"]):
            serve(projection["prefix"] + str(i), base64.b64decode(encoded))
        os.environ.update(projection["bindings"])
        selector = projection.get("selector")
        if selector and os.environ.get("GIT_CONFIG") == selector["file"]:
            os.environ["GIT_CONFIG"] = projection["prefix"] + str(selector["number"])
    code = subprocess.call(sys.argv[2:], stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stderr)
    if code == 0:
        with mutex:
            if failure:
                raise failure
            for handles in groups:
                require_spare(handles)
    return code


try:
    result = run()
except BaseException as error:
    print(f"Cannot serve Git configuration: {error}", file=sys.stderr, flush=True)
    result = 1
# The process owns the waits, callbacks and handles through Git's exit.
os._exit(c.c_int(result).value)
`;
