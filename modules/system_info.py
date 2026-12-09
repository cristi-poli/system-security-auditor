import platform
import psutil
import subprocess


def get_processor_name():
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                "(Get-CimInstance Win32_Processor -ErrorAction Stop).Name"
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=15
        )

        return result.stdout.strip() or platform.processor()

    except (subprocess.SubprocessError, OSError):
        return platform.processor()


def get_system_info():
    architecture = platform.machine()

    if architecture.upper() == "AMD64":
        architecture = "x86-64 (AMD64)"

    system_info = {
        "Operating System": f"{platform.system()} {platform.release()}",
        "OS Version": platform.version(),
        "Architecture": architecture,
        "Processor": get_processor_name(),
        "Physical Cores": psutil.cpu_count(logical=False),
        "Logical Cores": psutil.cpu_count(logical=True),
        "RAM": f"{psutil.virtual_memory().total / (1024 ** 3):.2f} GB"
    }

    return system_info
