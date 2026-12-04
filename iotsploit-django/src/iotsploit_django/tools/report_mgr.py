import datetime
import logging
import os

from iotsploit_django.tools.env_mgr import Env_Mgr

logger = logging.getLogger(__name__)


class Report_Mgr:
    __log_root_dir = "sat_logs"
    __log_date_format = "%Y-%m-%d %H:%M:%S"
    __raw_log_formatter =     logging.Formatter("%(message)s")
    __console_log_formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s", datefmt=__log_date_format)


    @staticmethod
    def Instance():
        return _instance

    def __init__(self):
        root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        Report_Mgr.__log_root_dir = root_dir + "/sat_logs"
        self.__currlog_dir = "{}/{}".format(Report_Mgr.__log_root_dir, "QUICK_TEST")

        Env_Mgr.Instance().set(Env_Mgr.ENV_PreFix + "LOG_DIR", self.__currlog_dir)

        self.__root_log_console_handler = None

        self.__teststep_log_file_handler = None
        self.__teststep_log_file_path = None

    def log_init(self):
        """Put this process's console handler on the root logger.

        Called by the host that wants it -- the shell -- rather than run when
        this module is imported, so importing the report manager does not
        reconfigure logging for every other host that imports it too.
        """
        if self.__root_log_console_handler:
            return

        self.__root_log_console_handler = logging.StreamHandler()
        self.__root_log_console_handler.setFormatter(Report_Mgr.__console_log_formatter)
        logging.getLogger().addHandler(self.__root_log_console_handler)

    def start_log_teststep_exec_process(self, test_step):
        if self.__teststep_log_file_handler != None:
            self.__teststep_log_file_handler.flush()
            logging.getLogger().removeHandler(self.__teststep_log_file_handler)

        log_name_compatible = test_step.name.replace(" ","_").replace("|","_")
        self.__teststep_log_file_path = "{}/TestStep/{}_{}##{}.log".format(self.__currlog_dir, datetime.datetime.now().timestamp(), test_step.pk, log_name_compatible)
        os.makedirs(os.path.dirname(self.__teststep_log_file_path), exist_ok=True)
        logger.info("TestStep LOG Start. FilePath:{} \n----------".format(self.__teststep_log_file_path))

        self.__teststep_log_file_handler = logging.FileHandler(self.__teststep_log_file_path, "w", encoding="utf-8")
        self.__teststep_log_file_handler.setFormatter(Report_Mgr.__raw_log_formatter)
        logging.getLogger().addHandler(self.__teststep_log_file_handler)

        self.__root_log_console_handler.setFormatter(Report_Mgr.__raw_log_formatter)

    def stop_log_teststep_exec_process(self):
        if self.__teststep_log_file_handler != None:
            self.__teststep_log_file_handler.flush()
            logging.getLogger().removeHandler(self.__teststep_log_file_handler)
        self.__teststep_log_file_handler = None

        logger.info("----------")
        self.__root_log_console_handler.setFormatter(Report_Mgr.__console_log_formatter)
        logger.info("TestStep LOG Finish. FilePath:{}".format(self.__teststep_log_file_path))

        if self.__teststep_log_file_path != None:
            with open(self.__teststep_log_file_path, 'r', encoding="utf-8") as f:
                log_content = f.read()

            self.__teststep_log_file_path = None
            return log_content
        else:
            return ""


_instance = Report_Mgr()
