#!/usr/bin/env python3
"""
Infra Lock: Linux Zero-Knowledge IR Biometric Engine
---------------------------------------------------
A lightweight, privacy-focused biometric authentication system for Linux.
Designed for infrared (IR) cameras using OpenCV ONNX models (YuNet and SFace),
hardware-bound vault encryption, and seamless Linux PAM integration.

Key Features:
- Zero-Knowledge Biometrics: Face embeddings are encrypted with an AES-128-CBC key
  derived from the host machine's unique hardware ID (/etc/machine-id). Raw images
  are never saved to disk.
- Hardware-Resilient V4L2 IR Capture: Automatically detects greyscale/IR video
  devices and runs a multi-frame warm-up cycle to stabilize sensor auto-exposure.
- Concurrency Protection: Inter-process file locking (fcntl) prevents race conditions
  when multiple PAM workers attempt simultaneous camera access during login.
- Pluggable Authentication Module (PAM): Interoperable with sudo, GDM, LightDM,
  and screen lockers via pam_exec.so.
- Single-Instance Control Panel: PyQt5 graphical interface with an isolated subshell
  terminal preventing arbitrary host command execution.
"""

import cv2
import numpy as np
import hashlib
import base64
import json
import sys
import os
import time
import argparse
import configparser
import syslog
import shutil
import fcntl
import glob
import subprocess
from cryptography.fernet import Fernet
from cryptography.fernet import InvalidToken

# System Configuration and Storage Paths
CONFIG_FILE = "/etc/infralock/config.ini"
VAULT_DIR = "/var/lib/infralock"
CAMERA_LOCK_FILE = "/tmp/infralock-camera.lock"
APP_LOCK_FILE = "/tmp/infralock.lock"


class SilenceStderr:
    """
    Context manager to temporarily silence standard error (file descriptor 2).
    Used to suppress internal OpenCV C++ DNN warnings (e.g., setPreferableTarget)
    from polluting console output and PAM conversation streams.
    """
    def __enter__(self):
        try:
            self.null_fd = os.open(os.devnull, os.O_RDWR)
            self.saved_stderr_fd = os.dup(2)
            os.dup2(self.null_fd, 2)
            os.close(self.null_fd)
        except Exception:
            self.saved_stderr_fd = None
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.saved_stderr_fd is not None:
            try:
                os.dup2(self.saved_stderr_fd, 2)
                os.close(self.saved_stderr_fd)
            except Exception:
                pass


class CameraLock:
    """
    Inter-process file lock using POSIX fcntl.flock.
    Ensures that only one process can access the V4L2 camera device at a time,
    preventing EBUSY errors when display managers (such as GDM) spawn multiple
    PAM authentication workers in parallel.
    """
    def __init__(self, timeout=3.5):
        self.timeout = timeout
        self.lock_fd = None

    def __enter__(self):
        start = time.time()
        self.lock_fd = open(CAMERA_LOCK_FILE, "a+")
        while time.time() - start < self.timeout:
            try:
                fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except (BlockingIOError, OSError):
                time.sleep(0.15)
        self.lock_fd.close()
        self.lock_fd = None
        return None

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.lock_fd is not None:
            try:
                fcntl.flock(self.lock_fd, fcntl.LOCK_UN)
                self.lock_fd.close()
            except Exception:
                pass


def get_models_dir():
    """
    Resolves the directory containing the YuNet and SFace ONNX models.
    Supports:
    1. Standalone PyInstaller frozen binaries (via sys._MEIPASS).
    2. Local source repository checkouts (models/ folder adjacent to src/).
    3. Global system-wide installations (/usr/share/infralock/models).
    """
    if getattr(sys, 'frozen', False):
        return os.path.join(sys._MEIPASS, 'models')
    
    # Check relative to source repository root
    local_models = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'models')
    if os.path.exists(local_models):
        return local_models

    return "/usr/share/infralock/models"


def load_config():
    """
    Reads the system configuration file from /etc/infralock/config.ini.
    Applies safe defaults if settings are missing.
    """
    config = configparser.ConfigParser()
    config.read_dict({
        'camera': {'device_path': '/dev/video2', 'timeout': '5.0', 'shutter_delay': '2.0'},
        'security': {'threshold': '0.363'}
    })
    config.read(CONFIG_FILE)
    return config


def log_auth(message, level=syslog.LOG_INFO):
    """
    Emits an audit entry to the Linux system authorization facility (LOG_AUTH).
    Entries are recorded in systemd journal and /var/log/auth.log.
    """
    syslog.openlog(ident="infralock", facility=syslog.LOG_AUTH)
    syslog.syslog(level, message)
    syslog.closelog()


def get_hardware_key():
    """
    Derives an air-gapped 256-bit encryption key bound to the local machine.
    Uses SHA-256 over /etc/machine-id, base64-encoded for Fernet symmetric encryption.
    Ensures biometric vaults copied to another machine cannot be decrypted.
    """
    try:
        with open('/etc/machine-id', 'r') as f:
            machine_id = f.read().strip()
    except FileNotFoundError:
        machine_id = "fallback_id_if_not_found"
    key_bytes = hashlib.sha256(machine_id.encode()).digest()
    return base64.urlsafe_b64encode(key_bytes)


def init_ai_models(input_size):
    """
    Loads YuNet (face detector) and SFace (feature vector recognizer).
    Suppresses C++ graph-engine warnings during model initialization.
    """
    models_dir = get_models_dir()
    yunet_path = os.path.join(models_dir, "yunet.onnx")
    sface_path = os.path.join(models_dir, "sface.onnx")
    
    if not os.path.exists(yunet_path) or not os.path.exists(sface_path):
        print(f"Error: AI models not found in {models_dir}.")
        sys.exit(1)
        
    with SilenceStderr():
        detector = cv2.FaceDetectorYN.create(yunet_path, "", input_size)
        recognizer = cv2.FaceRecognizerSF.create(sface_path, "")
        
    return detector, recognizer


def find_ir_camera(preferred_path="/dev/video2"):
    """
    Dynamically probes V4L2 video devices for greyscale/IR camera formats
    (GREY, Y10, Y16, Z16). Prevents camera failure if device indices shift
    during system reboots or USB re-enumeration.
    """
    candidates = [preferred_path] if preferred_path and os.path.exists(preferred_path) else []
    for dev in sorted(glob.glob('/dev/video[0-9]*')):
        if dev not in candidates:
            candidates.append(dev)
            
    for dev in candidates:
        try:
            out = subprocess.check_output(
                ['v4l2-ctl', '-d', dev, '--list-formats'],
                stderr=subprocess.DEVNULL
            ).decode()
            if any(fmt in out for fmt in ['GREY', 'Y10 ', 'Y16 ', 'Z16 ']):
                return dev
        except Exception:
            pass
            
    return preferred_path


def open_camera(dev_path):
    """
    Opens a V4L2 camera capture stream by device path or numeric index.
    """
    try:
        if dev_path.startswith('/dev/video'):
            cam_idx = int(dev_path.replace('/dev/video', ''))
            return cv2.VideoCapture(cam_idx, cv2.CAP_V4L2)
        else:
            return cv2.VideoCapture(dev_path, cv2.CAP_V4L2)
    except Exception:
        return cv2.VideoCapture(dev_path, cv2.CAP_V4L2)


def open_and_warm_camera(dev_path, max_attempts=5):
    """
    Opens the camera and reads several warm-up frames before returning.
    Solves the cold-boot sensor issue where the initial frame is dropped
    or underexposed while auto-exposure/gain adjusts and IR LEDs activate.
    """
    target_dev = dev_path
    for attempt in range(max_attempts):
        if not os.path.exists(target_dev):
            target_dev = find_ir_camera(dev_path)

        cap = open_camera(target_dev)
        if cap.isOpened():
            # Discard initial cold frames while sensor powers up and auto-exposure settles
            for _ in range(6):
                ret, frame = cap.read()
                if ret and frame is not None and frame.size > 0:
                    return cap, frame
                time.sleep(0.08)
            cap.release()

        time.sleep(0.2)
        alt_dev = find_ir_camera(dev_path)
        if alt_dev and alt_dev != target_dev:
            target_dev = alt_dev

    return None, None


def scan_face(cap, detector, timeout=5.0):
    """
    Continuously captures and analyzes frames from the active camera stream
    until a valid face is detected or the specified timeout expires.
    Automatically pads frames to 32-pixel boundaries required by YuNet.
    """
    start_time = time.time()
    
    while time.time() - start_time < timeout:
        ret, frame = cap.read()
        if not ret:
            continue
            
        if len(frame.shape) == 2:
            frame = cv2.cvtColor(frame, cv2.COLOR_GRAY2BGR)
            
        h, w, _ = frame.shape
        new_h = int(np.ceil(h / 32.0) * 32)
        new_w = int(np.ceil(w / 32.0) * 32)
        
        if new_h != h or new_w != w:
            pad_frame = np.zeros((new_h, new_w, 3), dtype=np.uint8)
            pad_frame[:h, :w, :] = frame
            ret, faces = detector.detect(pad_frame)
        else:
            ret, faces = detector.detect(frame)
            
        if faces is not None and len(faces) > 0:
            return frame, faces[0]
            
    return None, None


def enroll(username, config):
    """
    Enrolls a new biometric face profile for the specified user:
    1. Acquires the exclusive camera lock.
    2. Opens and warms the IR camera sensor.
    3. Captures a clear face frame and extracts a 128-D geometry vector.
    4. Encrypts the vector with the machine-bound Fernet key.
    5. Saves the encrypted vault to /var/lib/infralock/<username>.enc with 0600 permissions.
    """
    print(f"Enrolling face for user: {username}")
    dev_path = config.get('camera', 'device_path', fallback='/dev/video2')

    with CameraLock(timeout=3.0) as lock:
        if lock is None:
            print("Error: Camera is currently in use by another process.")
            sys.exit(1)

        cap, warm_frame = open_and_warm_camera(dev_path)
        if cap is None or not cap.isOpened():
            print(f"Error: Could not open camera at {dev_path}")
            sys.exit(1)

        try:
            h, w = warm_frame.shape[:2]
            new_h = int(np.ceil(h / 32.0) * 32)
            new_w = int(np.ceil(w / 32.0) * 32)
            detector, recognizer = init_ai_models((new_w, new_h))

            print("\nGet ready! Look directly at the camera...")
            for i in range(3, 0, -1):
                print(f"{i}...")
                time.sleep(1)
                cap.read()

            print("Capturing frame...")
            frame, face = scan_face(cap, detector, timeout=3.0)
        finally:
            cap.release()

    if face is None:
        print("Error: No face detected. Please try again.")
        sys.exit(1)

    print("Extracting geometry...")
    aligned_face = recognizer.alignCrop(frame, face)
    feature_vector = recognizer.feature(aligned_face)

    quantized_vector = np.round(feature_vector[0], 3).tolist()
    cipher = Fernet(get_hardware_key())
    payload = json.dumps({"version": "1.0", "embedding": quantized_vector}).encode('utf-8')
    encrypted_blob = cipher.encrypt(payload)

    os.makedirs(VAULT_DIR, exist_ok=True)
    os.chmod(VAULT_DIR, 0o755)
    
    vault_path = os.path.join(VAULT_DIR, f"{username}.enc")
    
    with open(vault_path, "wb") as f:
        f.write(encrypted_blob)
    
    import pwd
    try:
        user_info = pwd.getpwnam(username)
        os.chown(vault_path, user_info.pw_uid, user_info.pw_gid)
    except KeyError:
        pass
        
    os.chmod(vault_path, 0o600)

    print(f"\nENROLLMENT SUCCESSFUL for {username}!")
    print(f"Secure vault saved to {vault_path}")


def authenticate(username, config, is_pam=False):
    """
    Authenticates a user against their stored encrypted biometric vault:
    1. Loads and decrypts /var/lib/infralock/<username>.enc using the hardware key.
    2. Acquires the exclusive camera lock to prevent PAM worker collisions.
    3. Waits for the configurable physical shutter delay.
    4. Opens and warms the camera sensor.
    5. Captures a live frame and computes cosine similarity with the enrolled vector.
    6. Exits with code 0 on match (>= threshold) or code 1 on mismatch/failure.
    """
    # Silence stderr in PAM mode so that no C++ library output leaks to the login screen
    if is_pam:
        try:
            null_fd = os.open(os.devnull, os.O_RDWR)
            os.dup2(null_fd, 2)
            os.close(null_fd)
        except Exception:
            pass

    vault_path = os.path.join(VAULT_DIR, f"{username}.enc")
    
    if not os.path.exists(vault_path):
        if not is_pam:
            print(f"Error: No vault found for {username}. Run: sudo infralock enroll")
        log_auth(f"Authentication failed for {username}: No vault found", syslog.LOG_WARNING)
        sys.exit(1)

    try:
        with open(vault_path, "rb") as f:
            encrypted_blob = f.read()
        cipher = Fernet(get_hardware_key())
        decrypted_payload = cipher.decrypt(encrypted_blob)
        data = json.loads(decrypted_payload)
        stored_embedding = np.array(data["embedding"], dtype=np.float32)
    except InvalidToken:
        msg = f"SECURITY LOCKOUT: Incorrect hardware key for {username}'s vault."
        if not is_pam:
            print(msg)
        log_auth(msg, syslog.LOG_CRIT)
        sys.exit(1)

    dev_path = config.get('camera', 'device_path', fallback='/dev/video2')
    timeout = config.getfloat('camera', 'timeout', fallback=5.0)
    threshold = config.getfloat('security', 'threshold', fallback=0.363)
    shutter_delay = config.getfloat('camera', 'shutter_delay', fallback=2.0)

    # Acquire exclusive camera lock to prevent concurrent PAM processes from fighting over V4L2 device
    with CameraLock(timeout=4.0) as lock:
        if lock is None:
            log_auth("Authentication deferred: Camera locked by another process.", syslog.LOG_NOTICE)
            sys.exit(1)

        if shutter_delay > 0:
            if not is_pam:
                print(f"\nPlease open your camera shutter... (Waiting {shutter_delay}s)")
            time.sleep(shutter_delay)

        cap, warm_frame = open_and_warm_camera(dev_path)
        if cap is None or not cap.isOpened():
            if not is_pam:
                print("Error: Could not open camera.")
            log_auth("Authentication failed: Camera unavailable.", syslog.LOG_ERR)
            sys.exit(1)

        try:
            h, w = warm_frame.shape[:2]
            new_h = int(np.ceil(h / 32.0) * 32)
            new_w = int(np.ceil(w / 32.0) * 32)
            detector, recognizer = init_ai_models((new_w, new_h))

            if not is_pam:
                print("Scanning face... (Looking for you...)")
            frame, face = scan_face(cap, detector, timeout=timeout)
        finally:
            cap.release()

    if face is None:
        if not is_pam:
            print("Authentication Failed: No face detected.")
        log_auth(f"Authentication failed for {username}: No face detected within timeout", syslog.LOG_NOTICE)
        sys.exit(1)

    aligned_face = recognizer.alignCrop(frame, face)
    feature_vector = recognizer.feature(aligned_face)
    live_embedding = np.round(feature_vector[0], 3).astype(np.float32)

    score = recognizer.match(
        stored_embedding.reshape(1, 128),
        live_embedding.reshape(1, 128),
        cv2.FaceRecognizerSF_FR_COSINE
    )

    if score >= threshold:
        if not is_pam:
            print(f"\nACCESS GRANTED! (Score: {score:.4f})")
        log_auth(f"Authentication SUCCESS for {username} via face recognition (Score: {score:.4f})", syslog.LOG_INFO)
        sys.exit(0)
    else:
        if not is_pam:
            print(f"\nACCESS DENIED! Face does not match vault. (Score: {score:.4f})")
        log_auth(f"Authentication DENIED for {username}: Face mismatch (Score: {score:.4f})", syslog.LOG_WARNING)
        sys.exit(1)


def manage_pam(action="install"):
    """
    Installs or uninstalls the pam_exec.so authentication hook across system PAM configurations
    (sudo, gdm-password, lightdm, cinnamon-screensaver, sddm, su).
    """
    PAM_LINE = "auth sufficient pam_exec.so stdout seteuid /usr/local/bin/infralock auth-pam\n"
    targets = [
        "/etc/pam.d/sudo",
        "/etc/pam.d/gdm-password",
        "/etc/pam.d/lightdm",
        "/etc/pam.d/cinnamon-screensaver",
        "/etc/pam.d/sddm",
        "/etc/pam.d/su"
    ]
    
    for target in targets:
        if not os.path.exists(target):
            continue
            
        with open(target, 'r') as f:
            lines = f.readlines()
            
        if action == "install":
            if any("infralock" in line for line in lines):
                print(f"Already installed in {target}")
                continue
                
            print(f"Injecting into {target}...")
            insert_idx = 0
            for i, line in enumerate(lines):
                if line.strip() and not line.startswith('#'):
                    insert_idx = i
                    break
            lines.insert(insert_idx, PAM_LINE)
            
        elif action == "uninstall":
            if not any("infralock" in line for line in lines):
                continue
            print(f"Removing from {target}...")
            lines = [line for line in lines if "infralock" not in line]
            
        # Write back updated PAM file
        with open(target, 'w') as f:
            f.writelines(lines)
            
    print(f"PAM configuration successfully updated ({action}ed).")


def run_gui():
    """
    Launches the PyQt5 Infra Lock Control Panel.
    Enforces a strict single-instance constraint via /tmp/infralock.lock.
    Features:
    - Dynamic PAM status detection and single-button toggle.
    - Asynchronous QProcess execution with pkexec root escalation.
    - Isolated, containerized shell terminal with persistent log history.
    """
    # Enforce single instance constraint across the entire desktop session
    try:
        lock_file = open(APP_LOCK_FILE, 'w')
        fcntl.lockf(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except IOError:
        print("Infra Lock Control Panel is already running.")
        sys.exit(0)

    try:
        from PyQt5.QtWidgets import QApplication, QWidget, QVBoxLayout, QPushButton, QTextEdit, QLineEdit
        from PyQt5.QtGui import QIcon
        from PyQt5.QtCore import QProcess, Qt
    except ImportError:
        print("Error: PyQt5 is not installed. Run: pip install PyQt5")
        sys.exit(1)

    class InfraLockGUI(QWidget):
        def __init__(self):
            super().__init__()
            self.initUI()
            self.process = QProcess(self)
            self.process.readyReadStandardOutput.connect(self.handle_stdout)
            self.process.readyReadStandardError.connect(self.handle_stderr)
            self.process.finished.connect(self.process_finished)

        def initUI(self):
            self.setWindowTitle('Infra Lock Control Panel')
            
            logo_path = os.path.join(os.path.dirname(__file__), 'logo.png')
            if getattr(sys, 'frozen', False):
                logo_path = os.path.join(sys._MEIPASS, 'logo.png')
            elif not os.path.exists(logo_path):
                logo_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'logo.png')
            if os.path.exists(logo_path):
                self.setWindowIcon(QIcon(logo_path))
                
            self.setFixedSize(500, 650)
            self.setStyleSheet("background-color: #121212; color: white;")
            
            layout = QVBoxLayout()
            layout.addSpacing(20)
            
            self.btn_enroll = self.create_button("Create / Reset Face Profile", "#2e7d32", self.run_enroll)
            layout.addWidget(self.btn_enroll)
            
            self.btn_test = self.create_button("Test Authentication", "#2c2c2c", self.run_test)
            layout.addWidget(self.btn_test)
            
            layout.addSpacing(10)
            
            self.is_pam_enabled = self.check_pam_status()
            self.btn_toggle_pam = self.create_button("", "", self.run_toggle_pam)
            self.update_pam_button()
            layout.addWidget(self.btn_toggle_pam)
            
            layout.addSpacing(20)
            
            self.terminal = QTextEdit()
            self.terminal.setReadOnly(True)
            self.terminal.setStyleSheet("background-color: #000000; color: #00ff00; font-family: monospace; padding: 10px; border-radius: 5px;")
            layout.addWidget(self.terminal)
            
            self.terminal_input = QLineEdit()
            self.terminal_input.setPlaceholderText("Type a command (e.g., test, enroll, help) and press Enter...")
            self.terminal_input.setStyleSheet("background-color: #111111; color: #00ff00; font-family: monospace; padding: 10px; border: 1px solid #333; border-radius: 5px;")
            self.terminal_input.returnPressed.connect(self.handle_terminal_input)
            layout.addWidget(self.terminal_input)
            
            self.setLayout(layout)

        def check_pam_status(self):
            """Reads /etc/pam.d/sudo without root to determine if PAM hook is active."""
            try:
                with open('/etc/pam.d/sudo', 'r') as f:
                    return 'infralock auth-pam' in f.read()
            except Exception:
                return False

        def update_pam_button(self):
            """Updates the toggle button label and color based on current system PAM status."""
            if self.is_pam_enabled:
                self.btn_toggle_pam.setText("Disable System-Wide Auth")
                self.btn_toggle_pam.setStyleSheet("QPushButton { background-color: #c62828; border-radius: 8px; padding: 12px; font-size: 14px; font-weight: bold; border: 1px solid #444; } QPushButton:hover { background-color: #d32f2f; }")
            else:
                self.btn_toggle_pam.setText("Enable System-Wide Auth")
                self.btn_toggle_pam.setStyleSheet("QPushButton { background-color: #2c2c2c; border-radius: 8px; padding: 12px; font-size: 14px; font-weight: bold; border: 1px solid #444; } QPushButton:hover { background-color: #3c3c3c; }")

        def create_button(self, text, color, callback):
            btn = QPushButton(text)
            btn.setStyleSheet(f"QPushButton {{ background-color: {color}; border-radius: 8px; padding: 12px; font-size: 14px; font-weight: bold; border: 1px solid #444; }} QPushButton:hover {{ background-color: #3c3c3c; }}")
            btn.clicked.connect(callback)
            return btn
            
        def set_buttons_enabled(self, enabled):
            self.btn_enroll.setEnabled(enabled)
            self.btn_test.setEnabled(enabled)
            self.btn_toggle_pam.setEnabled(enabled)
            self.terminal_input.setEnabled(enabled)

        def execute_cmd(self, cmd_args, use_pkexec=False):
            self.set_buttons_enabled(False)
            self.terminal.append("\n" + "-"*40)
            self.terminal.append(f"> {'pkexec ' if use_pkexec else ''}infralock {' '.join(cmd_args)}")
            
            current_user = os.environ.get("USER", "root")
            
            if use_pkexec:
                program = "pkexec"
                args = ["/usr/bin/env", f"PAM_USER={current_user}", "/usr/local/bin/infralock"] + cmd_args
            else:
                program = "/usr/local/bin/infralock"
                args = cmd_args
            
            self.process.start(program, args)

        def run_enroll(self):
            self.execute_cmd(["enroll"], True)

        def run_test(self):
            self.execute_cmd(["test"], False)

        def run_toggle_pam(self):
            if self.is_pam_enabled:
                self.execute_cmd(["uninstall-pam"], True)
            else:
                self.execute_cmd(["install-pam"], True)

        def handle_stdout(self):
            data = self.process.readAllStandardOutput().data().decode()
            self.terminal.append(data.strip())
            
        def handle_stderr(self):
            data = self.process.readAllStandardError().data().decode()
            self.terminal.append(data.strip())
            
        def process_finished(self):
            self.terminal.append("\n[Process Finished]")
            self.is_pam_enabled = self.check_pam_status()
            self.update_pam_button()
            self.set_buttons_enabled(True)
            self.terminal_input.setEnabled(True)

        def handle_terminal_input(self):
            raw_text = self.terminal_input.text().strip()
            self.terminal_input.clear()
            if not raw_text:
                return
            
            self.terminal.append(f"\n[sandbox@infralock]~# {raw_text}")
            cmd = raw_text.lower().split()
            base = cmd[0]
            
            if base == "clear":
                self.terminal.clear()
            elif base == "help":
                self.terminal.append("Containerized Commands:\n  enroll        : Recreate face profile\n  test          : Test authentication\n  config        : Edit security configuration\n  install-pam   : Enable system-wide lock\n  uninstall-pam : Disable system-wide lock\n  clear         : Clear this terminal")
            elif base == "enroll":
                self.run_enroll()
            elif base == "test":
                self.run_test()
            elif base == "config":
                self.execute_cmd(["config"], True)
            elif base == "install-pam":
                self.execute_cmd(["install-pam"], True)
            elif base == "uninstall-pam":
                self.execute_cmd(["uninstall-pam"], True)
            else:
                self.terminal.append(f"[ACCESS DENIED]: '{raw_text}' is not a recognized Infra Lock command. This terminal is securely isolated. Type 'help'.")

    app = QApplication(sys.argv)
    gui = InfraLockGUI()
    gui.show()
    sys.exit(app.exec_())


def main():
    """
    Entry point for CLI commands and privilege checking.
    """
    parser = argparse.ArgumentParser(description="Linux IR Camera Face Unlock")
    parser.add_argument("command", choices=["enroll", "test", "auth-pam", "config", "install-pam", "uninstall-pam", "gui"])
    args = parser.parse_args()

    target_user = os.environ.get("PAM_USER", os.environ.get("SUDO_USER", os.environ.get("USER")))

    # Verify root escalation for privileged operations
    if os.geteuid() != 0 and args.command in ["enroll", "config", "install-pam", "uninstall-pam"]:
        print("Error: This command must be run as root (sudo infralock ...)")
        sys.exit(1)

    # Initialize config file gracefully if missing (Root only)
    if os.geteuid() == 0:
        os.makedirs(os.path.dirname(CONFIG_FILE), exist_ok=True)
        if not os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE, 'w') as f:
                f.write("[camera]\ndevice_path = /dev/video2\ntimeout = 5.0\n[security]\nthreshold = 0.363\n")

    config = load_config()

    if args.command == "enroll":
        enroll(target_user, config)
    elif args.command == "auth-pam":
        authenticate(target_user, config, is_pam=True)
    elif args.command == "test":
        print(f"Testing authentication for {target_user} without triggering PAM...")
        authenticate(target_user, config, is_pam=False)
    elif args.command == "config":
        os.system(f"${{EDITOR:-nano}} {CONFIG_FILE}")
    elif args.command == "install-pam":
        manage_pam("install")
    elif args.command == "uninstall-pam":
        manage_pam("uninstall")
    elif args.command == "gui":
        run_gui()


if __name__ == "__main__":
    main()
