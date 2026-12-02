import logging
import os
import sys
from datetime import datetime

from descope import AuthException, DescopeClient

# Shared logger: INFO+ goes to the console, DEBUG+ to the log file.
log = logging.getLogger("migration")


def setup_logging(provider=""):
    log_directory = "logs"
    os.makedirs(log_directory, exist_ok=True)

    dt_string = datetime.now().strftime("%d_%m_%Y_%H:%M:%S")
    logging_file_name = os.path.join(log_directory, f"migration_log_{provider}{provider and '_'}{dt_string}.log")

    file_handler = logging.FileHandler(logging_file_name)
    file_handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
    # Root keeps third-party INFO+ in the file, as before.
    logging.basicConfig(level=logging.INFO, handlers=[file_handler])

    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.INFO)
    console.setFormatter(logging.Formatter("%(message)s"))
    log.setLevel(logging.DEBUG)
    log.addHandler(console)


def initialize_descope():
    DESCOPE_PROJECT_ID = os.getenv("DESCOPE_PROJECT_ID")
    DESCOPE_MANAGEMENT_KEY = os.getenv("DESCOPE_MANAGEMENT_KEY")

    try:
        descope_client = DescopeClient(project_id=DESCOPE_PROJECT_ID, management_key=DESCOPE_MANAGEMENT_KEY)
    except AuthException as error:
        log.error(f"Failed to initialize Descope Client: {error}")
        sys.exit()

    return descope_client
