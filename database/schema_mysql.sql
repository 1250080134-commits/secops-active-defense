
/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!50503 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;
DROP TABLE IF EXISTS `access_logs`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `access_logs` (
  `id` int NOT NULL AUTO_INCREMENT,
  `timestamp` datetime NOT NULL DEFAULT (now()),
  `source_ip` varchar(45) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `destination_ip` varchar(45) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `port` int DEFAULT NULL,
  `protocol` varchar(10) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `action` enum('allow','deny') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `message` text CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci,
  PRIMARY KEY (`id`),
  KEY `ix_access_logs_id` (`id`),
  KEY `ix_access_logs_source_ip` (`source_ip`),
  KEY `ix_access_logs_timestamp` (`timestamp`),
  KEY `ix_access_logs_action` (`action`),
  KEY `ix_access_logs_src_dst_time` (`source_ip`,`destination_ip`,`timestamp`),
  KEY `ix_access_logs_destination_ip` (`destination_ip`),
  KEY `ix_access_logs_port` (`port`)
) ENGINE=InnoDB AUTO_INCREMENT=24 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `access_logs` WRITE;
/*!40000 ALTER TABLE `access_logs` DISABLE KEYS */;
INSERT INTO `access_logs` VALUES (1,'2026-11-21 00:50:03','192.168.14.128','192.168.10.10',8000,'HTTP','deny','[CLIENT-WEB] Chặn payload \'\' OR 1=1 --\' (SQL Injection (Auth Bypass))'),(2,'2026-12-01 14:55:41','127.0.0.1','192.168.10.10',8000,'HTTP','allow','[CLIENT-WEB] User \'khachhang_an\' created order #1000 (Gói Cloud Server Enterprise NVMe x2)'),(3,'2026-12-01 14:56:39','127.0.0.1','192.168.10.10',8000,'HTTP','allow','[CLIENT-WEB] User \'khachhang_an\' created order #1001 (Gói Cloud Server Enterprise NVMe x2)'),(4,'2026-12-03 21:40:17','127.0.0.1','192.168.10.10',8000,'HTTP','deny','[VIRTUAL-PATCH] Blocked cross-user access to order #999'),(5,'2026-12-03 21:43:25','127.0.0.1','192.168.10.10',8000,'HTTP','allow','[CLIENT-WEB] User \'khachhang_an\' created order #1002 (Gói Cloud Server Enterprise NVMe x1)'),(6,'2026-12-03 21:43:27','127.0.0.1','192.168.10.10',8000,'HTTP','deny','[VIRTUAL-PATCH] Blocked cross-user access to order #999'),(7,'2026-12-03 21:43:59','127.0.0.1','192.168.10.10',8000,'HTTP','deny','[VIRTUAL-PATCH] Blocked cross-user access to order #999'),(8,'2026-12-03 21:44:02','192.168.14.128','192.168.10.10',8000,'HTTP','deny','[CLIENT-WEB] WAF blocked query \'\' OR 1=1 --\' (SQL Input Filter Violation)'),(9,'2026-12-03 21:52:04','127.0.0.1','192.168.10.10',8000,'HTTP','allow','[CLIENT-WEB] User \'khachhang_an\' created order #1003 (Gói Cloud Server Enterprise NVMe x2)'),(10,'2026-12-03 21:57:48','127.0.0.1','192.168.10.10',8000,'HTTP','deny','[VIRTUAL-PATCH] Blocked cross-user access to order #999'),(11,'2026-12-03 22:02:19','127.0.0.1','192.168.10.10',8000,'HTTP','allow','[CLIENT-WEB] User \'khachhang_an\' created order #1004 (Gói Cloud Server Enterprise NVMe x1)'),(12,'2026-12-03 22:02:26','127.0.0.1','192.168.10.10',8000,'HTTP','deny','[VIRTUAL-PATCH] Blocked cross-user access to order #999'),(13,'2026-12-03 22:03:14','192.168.14.128','192.168.10.10',8000,'HTTP','deny','[CLIENT-WEB] WAF blocked query \'\' OR 1=1 --\' (SQL Input Filter Violation)'),(14,'2026-12-04 04:20:43','127.0.0.1','192.168.10.10',8000,'HTTP','allow','[CLIENT-WEB] User \'khachhang_an\' created order #1005 (Gói Cloud Server Enterprise NVMe x2)'),(16,'2026-12-04 12:32:54','127.0.0.1','192.168.10.10',8000,'HTTP','allow','[CLIENT-WEB] User \'khachhang_an\' created order #1006 (Gói Cloud Server Enterprise NVMe x2)'),(20,'2026-12-04 12:40:59','127.0.0.1','192.168.10.10',8000,'HTTP','allow','[CLIENT-WEB] User \'khachhang_an\' created order #1007 (Máy chủ Cloud Doanh nghiệp NVMe x2)');
/*!40000 ALTER TABLE `access_logs` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `api_endpoints`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `api_endpoints` (
  `id` int NOT NULL AUTO_INCREMENT,
  `path` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `method` enum('GET','POST','PUT','DELETE','PATCH','HEAD','OPTIONS') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `host_id` int NOT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_api_endpoints_host_path_method` (`host_id`,`path`,`method`),
  KEY `ix_api_endpoints_path` (`path`),
  KEY `ix_api_endpoints_method` (`method`),
  KEY `ix_api_endpoints_id` (`id`),
  KEY `ix_api_endpoints_created_at` (`created_at`),
  KEY `ix_api_endpoints_host_id` (`host_id`),
  KEY `ix_api_endpoints_method_path` (`method`,`path`),
  CONSTRAINT `api_endpoints_ibfk_1` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=7 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `api_endpoints` WRITE;
/*!40000 ALTER TABLE `api_endpoints` DISABLE KEYS */;
INSERT INTO `api_endpoints` VALUES (1,'/api/v1/assets/hosts','GET',1,'2026-11-16 21:33:30','2026-11-16 21:33:30'),(2,'/api/v1/security/isolate','POST',1,'2026-11-16 21:33:30','2026-11-16 21:33:30'),(3,'/api/v1/client/products','GET',3,'2026-11-16 21:33:30','2026-11-16 21:33:30'),(4,'/api/v1/client/orders/{order_id}','GET',3,'2026-11-16 21:33:30','2026-11-16 21:33:30');
/*!40000 ALTER TABLE `api_endpoints` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `audit_logs`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `audit_logs` (
  `id` int NOT NULL AUTO_INCREMENT,
  `user_id` int DEFAULT NULL,
  `action` enum('create','update','delete') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `table_name` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `record_id` int NOT NULL,
  `changes` text CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `timestamp` datetime NOT NULL DEFAULT (now()),
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  KEY `ix_audit_logs_table_record_time` (`table_name`,`record_id`,`timestamp`),
  KEY `ix_audit_logs_action` (`action`),
  KEY `ix_audit_logs_record_id` (`record_id`),
  KEY `ix_audit_logs_user_id` (`user_id`),
  KEY `ix_audit_logs_table_name` (`table_name`),
  KEY `ix_audit_logs_created_at` (`created_at`),
  KEY `ix_audit_logs_id` (`id`),
  KEY `ix_audit_logs_timestamp` (`timestamp`),
  CONSTRAINT `audit_logs_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB AUTO_INCREMENT=96 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `audit_logs` WRITE;
/*!40000 ALTER TABLE `audit_logs` DISABLE KEYS */;
INSERT INTO `audit_logs` VALUES (1,1,'create','system_init',1,'{\"event\": \"database_schema_v2_initialized\", \"tables\": 22}','2026-12-01 07:55:00','2026-12-01 14:54:59','2026-12-01 14:54:59'),(2,2,'create','hosts',4,'{\"hostname\": \"test-node-7005e\", \"ip_address\": \"10.99.113.10\", \"mac_address\": null}','2026-12-01 07:55:01','2026-12-01 14:55:01','2026-12-01 14:55:01'),(3,2,'delete','hosts',4,'{\"hostname\": \"test-node-7005e\", \"ip_address\": \"10.99.113.10\"}','2026-12-01 07:55:01','2026-12-01 14:55:01','2026-12-01 14:55:01'),(4,NULL,'create','users',6,'{\"event\": \"public_register\", \"username\": \"cust_720805\", \"role\": \"customer\"}','2026-12-01 07:55:42','2026-12-01 14:55:41','2026-12-01 14:55:41'),(5,4,'create','orders',1000,'{\"product_id\": 1, \"quantity\": 2, \"total\": \"9.000.000 VNĐ\"}','2026-12-01 07:55:42','2026-12-01 14:55:41','2026-12-01 14:55:41'),(6,2,'create','hosts',5,'{\"hostname\": \"test-node-f23a2\", \"ip_address\": \"10.99.43.10\", \"mac_address\": null}','2026-12-01 07:55:42','2026-12-01 14:55:41','2026-12-01 14:55:41'),(7,2,'delete','hosts',5,'{\"hostname\": \"test-node-f23a2\", \"ip_address\": \"10.99.43.10\"}','2026-12-01 07:55:42','2026-12-01 14:55:41','2026-12-01 14:55:41'),(8,NULL,'create','users',7,'{\"event\": \"public_register\", \"username\": \"cust_2b53dd\", \"role\": \"customer\"}','2026-12-01 07:56:39','2026-12-01 14:56:39','2026-12-01 14:56:39'),(9,4,'create','orders',1001,'{\"product_id\": 1, \"quantity\": 2, \"total\": \"9.000.000 VNĐ\"}','2026-12-01 07:56:39','2026-12-01 14:56:39','2026-12-01 14:56:39'),(10,2,'create','hosts',6,'{\"hostname\": \"test-node-ba3ea\", \"ip_address\": \"10.99.187.10\", \"mac_address\": null}','2026-12-01 07:56:40','2026-12-01 14:56:39','2026-12-01 14:56:39'),(11,2,'delete','hosts',6,'{\"hostname\": \"test-node-ba3ea\", \"ip_address\": \"10.99.187.10\"}','2026-12-01 07:56:40','2026-12-01 14:56:39','2026-12-01 14:56:39'),(12,2,'create','backup_snapshots',2,'{\"snapshot_name\": \"snap-prod-api-gateway-01-20261201_075639-full\", \"size_bytes\": 45152, \"engine\": \"mysqldump\", \"sha256\": \"df7813a1fdc9799d\"}','2026-12-01 07:56:40','2026-12-01 14:56:39','2026-12-01 14:56:39'),(13,1,'update','restore_operations',3,'{\"snapshot_id\": 2, \"snapshot_name\": \"snap-prod-api-gateway-01-20261201_075639-full\", \"status\": \"success\"}','2026-12-01 07:56:41','2026-12-01 14:56:41','2026-12-01 14:56:41'),(14,2,'create','scan_results',3,'{\"target_url\": \"http://127.0.0.1:19999\", \"scan_type\": \"sensitive_files\", \"vulnerabilities\": 0, \"cvss_max\": \"0.0\"}','2026-12-01 07:56:45','2026-12-01 14:56:45','2026-12-01 14:56:45'),(15,1,'create','scan_results',4,'{\"target_url\": \"http://127.0.0.1:8000\", \"scan_type\": \"all\", \"vulnerabilities\": 0, \"cvss_max\": \"5.3\"}','2026-12-03 14:40:17','2026-12-03 21:40:17','2026-12-03 21:40:17'),(16,1,'delete','virtual_patch_rules',2,'{\"action\": \"disable_virtual_patch\", \"target\": \"/.env\"}','2026-12-03 14:40:31','2026-12-03 21:40:30','2026-12-03 21:40:30'),(17,1,'create','virtual_patch_rules',5,'{\"action\": \"enable_virtual_patch\", \"target\": \"/.env\"}','2026-12-03 14:40:32','2026-12-03 21:40:31','2026-12-03 21:40:31'),(18,1,'delete','virtual_patch_rules',4,'{\"action\": \"disable_virtual_patch\", \"target\": \"/api/v1/client/orders/999\"}','2026-12-03 14:40:33','2026-12-03 21:40:32','2026-12-03 21:40:32'),(19,1,'create','virtual_patch_rules',6,'{\"action\": \"enable_virtual_patch\", \"target\": \"/api/v1/client/orders/999\"}','2026-12-03 14:40:33','2026-12-03 21:40:33','2026-12-03 21:40:33'),(20,1,'update','remediation_tickets',8,'{\"ticket_id\": \"SEC-1121-2495\", \"status\": \"open -> resolved\"}','2026-12-03 14:40:34','2026-12-03 21:40:34','2026-12-03 21:40:34'),(21,1,'update','remediation_tickets',8,'{\"ticket_id\": \"SEC-1121-2495\", \"status\": \"resolved -> open\"}','2026-12-03 14:40:37','2026-12-03 21:40:37','2026-12-03 21:40:37'),(22,1,'create','security_alerts',13,'{\"alert_type\": \"Port Security Violation - Rogue Asset\", \"severity\": \"critical\", \"source_ip\": \"198.51.100.88\"}','2026-12-03 14:40:40','2026-12-03 21:40:39','2026-12-03 21:40:39'),(23,1,'create','firewall_blacklist',5,'{\"ip_address\": \"198.51.100.88\", \"trigger_alert_id\": 13}','2026-12-03 14:40:40','2026-12-03 21:40:40','2026-12-03 21:40:40'),(24,1,'delete','firewall_blacklist',5,'{\"action\": \"unisolate\", \"target\": \"198.51.100.88\", \"reason\": \"Admin Remediation via React Dashboard\"}','2026-12-03 14:40:41','2026-12-03 21:40:41','2026-12-03 21:40:41'),(25,1,'create','hosts',7,'{\"hostname\": \"qa-ui-host\", \"ip_address\": \"10.88.0.55\", \"mac_address\": \"00:aa:bb:cc:dd:ee\"}','2026-12-03 14:41:07','2026-12-03 21:41:07','2026-12-03 21:41:07'),(26,1,'create','service_ports',5,'{\"host_id\": 7, \"port\": \"8443/tcp\", \"service\": \"https-alt\"}','2026-12-03 14:41:09','2026-12-03 21:41:09','2026-12-03 21:41:09'),(27,1,'create','api_endpoints',5,'{\"host_id\": 7, \"method\": \"GET\", \"path\": \"/api/v1/qa-check\"}','2026-12-03 14:41:10','2026-12-03 21:41:10','2026-12-03 21:41:10'),(28,1,'create','ip_allocations',5,'{\"ip_address\": \"10.88.0.60\", \"hostname\": \"qa-ipam\", \"is_assigned\": true}','2026-12-03 14:41:12','2026-12-03 21:41:12','2026-12-03 21:41:12'),(29,1,'delete','ip_allocations',5,'{\"ip_address\": \"10.88.0.60\"}','2026-12-03 14:41:16','2026-12-03 21:41:16','2026-12-03 21:41:16'),(30,1,'create','config_files',3,'{\"host_id\": 7, \"path\": \"/etc/qa/test.conf\"}','2026-12-03 14:41:19','2026-12-03 21:41:19','2026-12-03 21:41:19'),(31,1,'delete','hosts',7,'{\"hostname\": \"qa-ui-host\", \"ip_address\": \"10.88.0.55\"}','2026-12-03 14:41:36','2026-12-03 21:41:35','2026-12-03 21:41:35'),(32,1,'create','backup_snapshots',3,'{\"snapshot_name\": \"snap-prod-api-gateway-01-20261203_144151-full\", \"size_bytes\": 47793, \"engine\": \"mysqldump\", \"sha256\": \"02a7f06454436cd6\"}','2026-12-03 14:41:52','2026-12-03 21:41:52','2026-12-03 21:41:52'),(33,1,'update','restore_operations',4,'{\"snapshot_id\": 3, \"snapshot_name\": \"snap-prod-api-gateway-01-20261203_144151-full\", \"status\": \"success\"}','2026-12-03 14:41:55','2026-12-03 21:41:54','2026-12-03 21:41:54'),(34,1,'create','users',8,'{\"event\": \"admin_create_user\", \"username\": \"qa_ui_user\", \"role\": \"viewer\"}','2026-12-03 14:42:13','2026-12-03 21:42:13','2026-12-03 21:42:13'),(35,1,'update','users',8,'{\"target_username\": \"qa_ui_user\", \"role\": \"viewer -> analyst\"}','2026-12-03 14:42:14','2026-12-03 21:42:14','2026-12-03 21:42:14'),(36,1,'update','users',8,'{\"target_username\": \"qa_ui_user\", \"is_active\": false}','2026-12-03 14:42:15','2026-12-03 21:42:14','2026-12-03 21:42:14'),(37,1,'update','users',8,'{\"target_username\": \"qa_ui_user\", \"is_active\": true}','2026-12-03 14:42:16','2026-12-03 21:42:15','2026-12-03 21:42:15'),(38,4,'create','orders',1002,'{\"product_id\": 1, \"quantity\": 1, \"total\": \"4.500.000 VNĐ\"}','2026-12-03 14:43:26','2026-12-03 21:43:25','2026-12-03 21:43:25'),(39,1,'delete','firewall_blacklist',6,'{\"action\": \"unisolate\", \"target\": \"192.168.14.128\", \"reason\": \"Admin Remediation via React Dashboard\"}','2026-12-03 14:44:27','2026-12-03 21:44:27','2026-12-03 21:44:27'),(40,NULL,'create','users',12,'{\"event\": \"public_register\", \"username\": \"cust_ee12e5\", \"role\": \"customer\"}','2026-12-03 14:52:04','2026-12-03 21:52:04','2026-12-03 21:52:04'),(41,4,'create','orders',1003,'{\"product_id\": 1, \"quantity\": 2, \"total\": \"9.000.000 VNĐ\"}','2026-12-03 14:52:04','2026-12-03 21:52:04','2026-12-03 21:52:04'),(42,2,'create','hosts',8,'{\"hostname\": \"test-node-5755b\", \"ip_address\": \"10.99.88.10\", \"mac_address\": null}','2026-12-03 14:52:04','2026-12-03 21:52:04','2026-12-03 21:52:04'),(43,2,'delete','hosts',8,'{\"hostname\": \"test-node-5755b\", \"ip_address\": \"10.99.88.10\"}','2026-12-03 14:52:04','2026-12-03 21:52:04','2026-12-03 21:52:04'),(44,2,'create','backup_snapshots',4,'{\"snapshot_name\": \"snap-prod-api-gateway-01-20261203_145204-full\", \"size_bytes\": 52411, \"engine\": \"mysqldump\", \"sha256\": \"5e9ef2d8f653a8a1\"}','2026-12-03 14:52:05','2026-12-03 21:52:04','2026-12-03 21:52:04'),(45,1,'update','restore_operations',5,'{\"snapshot_id\": 4, \"snapshot_name\": \"snap-prod-api-gateway-01-20261203_145204-full\", \"status\": \"success\"}','2026-12-03 14:52:06','2026-12-03 21:52:05','2026-12-03 21:52:05'),(46,2,'create','scan_results',5,'{\"target_url\": \"http://127.0.0.1:19999\", \"scan_type\": \"sensitive_files\", \"vulnerabilities\": 0, \"cvss_max\": \"0.0\"}','2026-12-03 14:52:10','2026-12-03 21:52:10','2026-12-03 21:52:10'),(47,1,'create','scan_results',6,'{\"target_url\": \"http://127.0.0.1:8000\", \"scan_type\": \"all\", \"vulnerabilities\": 0, \"cvss_max\": \"5.3\"}','2026-12-03 14:57:48','2026-12-03 21:57:48','2026-12-03 21:57:48'),(48,1,'delete','virtual_patch_rules',5,'{\"action\": \"disable_virtual_patch\", \"target\": \"/.env\"}','2026-12-03 14:57:49','2026-12-03 21:57:48','2026-12-03 21:57:48'),(49,1,'create','virtual_patch_rules',7,'{\"action\": \"enable_virtual_patch\", \"target\": \"/.env\"}','2026-12-03 14:57:54','2026-12-03 21:57:54','2026-12-03 21:57:54'),(50,1,'update','remediation_tickets',8,'{\"ticket_id\": \"SEC-1121-2495\", \"status\": \"open -> resolved\"}','2026-12-03 14:58:00','2026-12-03 21:57:59','2026-12-03 21:57:59'),(51,1,'update','remediation_tickets',8,'{\"ticket_id\": \"SEC-1121-2495\", \"status\": \"resolved -> open\"}','2026-12-03 14:58:15','2026-12-03 21:58:15','2026-12-03 21:58:15'),(52,1,'create','security_alerts',15,'{\"alert_type\": \"Port Security Violation - Rogue Asset\", \"severity\": \"critical\", \"source_ip\": \"198.51.100.99\"}','2026-12-03 14:58:17','2026-12-03 21:58:16','2026-12-03 21:58:16'),(53,1,'create','firewall_blacklist',7,'{\"ip_address\": \"198.51.100.99\", \"trigger_alert_id\": 15}','2026-12-03 14:58:17','2026-12-03 21:58:16','2026-12-03 21:58:16'),(54,1,'delete','firewall_blacklist',7,'{\"action\": \"unisolate\", \"target\": \"198.51.100.99\", \"reason\": \"Admin Remediation via React Dashboard\"}','2026-12-03 14:58:18','2026-12-03 21:58:17','2026-12-03 21:58:17'),(55,1,'create','hosts',9,'{\"hostname\": \"recheck-node\", \"ip_address\": \"10.88.0.77\", \"mac_address\": \"00:11:22:33:44:77\"}','2026-12-03 14:58:47','2026-12-03 21:58:47','2026-12-03 21:58:47'),(56,1,'create','service_ports',6,'{\"host_id\": 9, \"port\": \"9090/tcp\", \"service\": \"metrics\"}','2026-12-03 14:58:48','2026-12-03 21:58:48','2026-12-03 21:58:48'),(57,1,'create','api_endpoints',6,'{\"host_id\": 9, \"method\": \"GET\", \"path\": \"/api/v1/metrics\"}','2026-12-03 14:59:11','2026-12-03 21:59:10','2026-12-03 21:59:10'),(58,1,'create','ip_allocations',6,'{\"ip_address\": \"10.88.0.78\", \"hostname\": \"recheck-ipam\", \"is_assigned\": true}','2026-12-03 14:59:12','2026-12-03 21:59:12','2026-12-03 21:59:12'),(59,1,'delete','ip_allocations',6,'{\"ip_address\": \"10.88.0.78\"}','2026-12-03 14:59:15','2026-12-03 21:59:14','2026-12-03 21:59:14'),(60,1,'create','config_files',4,'{\"host_id\": 9, \"path\": \"/etc/recheck.conf\"}','2026-12-03 14:59:17','2026-12-03 21:59:16','2026-12-03 21:59:16'),(61,1,'delete','hosts',9,'{\"hostname\": \"recheck-node\", \"ip_address\": \"10.88.0.77\"}','2026-12-03 14:59:19','2026-12-03 21:59:18','2026-12-03 21:59:18'),(62,1,'create','backup_snapshots',5,'{\"snapshot_name\": \"snap-prod-api-gateway-01-20261203_145938-full\", \"size_bytes\": 55266, \"engine\": \"mysqldump\", \"sha256\": \"9eb5ead9f32102ce\"}','2026-12-03 14:59:39','2026-12-03 21:59:38','2026-12-03 21:59:38'),(63,1,'update','restore_operations',6,'{\"snapshot_id\": 5, \"snapshot_name\": \"snap-prod-api-gateway-01-20261203_145938-full\", \"status\": \"success\"}','2026-12-03 14:59:40','2026-12-03 21:59:40','2026-12-03 21:59:40'),(64,1,'create','users',13,'{\"event\": \"admin_create_user\", \"username\": \"recheck_u\", \"role\": \"customer\"}','2026-12-03 15:00:30','2026-12-03 22:00:29','2026-12-03 22:00:29'),(65,1,'update','users',13,'{\"target_username\": \"recheck_u\", \"role\": \"customer -> viewer\"}','2026-12-03 15:00:50','2026-12-03 22:00:50','2026-12-03 22:00:50'),(66,1,'update','users',13,'{\"target_username\": \"recheck_u\", \"is_active\": false}','2026-12-03 15:00:51','2026-12-03 22:00:51','2026-12-03 22:00:51'),(67,1,'update','users',13,'{\"target_username\": \"recheck_u\", \"is_active\": true}','2026-12-03 15:01:07','2026-12-03 22:01:07','2026-12-03 22:01:07'),(68,4,'create','orders',1004,'{\"product_id\": 1, \"quantity\": 1, \"total\": \"4.500.000 VNĐ\"}','2026-12-03 15:02:20','2026-12-03 22:02:19','2026-12-03 22:02:19'),(69,1,'delete','firewall_blacklist',8,'{\"action\": \"unisolate\", \"target\": \"192.168.14.128\", \"reason\": \"Admin Remediation via React Dashboard\"}','2026-12-03 15:03:32','2026-12-03 22:03:32','2026-12-03 22:03:32'),(70,NULL,'create','users',14,'{\"event\": \"public_register\", \"username\": \"cust_ff6329\", \"role\": \"customer\"}','2026-12-03 21:20:44','2026-12-04 04:20:43','2026-12-04 04:20:43'),(71,4,'create','orders',1005,'{\"product_id\": 1, \"quantity\": 2, \"total\": \"9.000.000 VNĐ\"}','2026-12-03 21:20:44','2026-12-04 04:20:43','2026-12-04 04:20:43'),(72,2,'create','hosts',10,'{\"hostname\": \"test-node-a68ee\", \"ip_address\": \"10.99.167.10\", \"mac_address\": null}','2026-12-03 21:20:44','2026-12-04 04:20:44','2026-12-04 04:20:44'),(73,2,'delete','hosts',10,'{\"hostname\": \"test-node-a68ee\", \"ip_address\": \"10.99.167.10\"}','2026-12-03 21:20:44','2026-12-04 04:20:44','2026-12-04 04:20:44'),(74,2,'create','backup_snapshots',6,'{\"snapshot_name\": \"snap-prod-api-gateway-01-20261203_212044-full\", \"size_bytes\": 57103, \"engine\": \"mysqldump\", \"sha256\": \"756a34464b562e72\"}','2026-12-03 21:20:44','2026-12-04 04:20:44','2026-12-04 04:20:44'),(75,1,'update','restore_operations',7,'{\"snapshot_id\": 6, \"snapshot_name\": \"snap-prod-api-gateway-01-20261203_212044-full\", \"status\": \"success\"}','2026-12-03 21:20:46','2026-12-04 04:20:45','2026-12-04 04:20:45'),(76,2,'create','scan_results',7,'{\"target_url\": \"http://127.0.0.1:19999\", \"scan_type\": \"sensitive_files\", \"vulnerabilities\": 0, \"cvss_max\": \"0.0\"}','2026-12-03 21:20:50','2026-12-04 04:20:49','2026-12-04 04:20:49'),(77,1,'delete','firewall_blacklist',9,'{\"action\": \"unisolate\", \"target\": \"198.51.100.201\", \"reason\": \"Cleanup after Brute-Force E2E test\"}','2026-12-03 21:20:51','2026-12-04 04:20:50','2026-12-04 04:20:50'),(78,NULL,'create','users',15,'{\"event\": \"public_register\", \"username\": \"cust_5b9e35\", \"role\": \"customer\"}','2026-12-04 05:32:54','2026-12-04 12:32:54','2026-12-04 12:32:54'),(79,4,'create','orders',1006,'{\"product_id\": 1, \"quantity\": 2, \"total\": \"9.000.000 VNĐ\"}','2026-12-04 05:32:55','2026-12-04 12:32:54','2026-12-04 12:32:54'),(80,2,'create','hosts',11,'{\"hostname\": \"test-node-d5d8e\", \"ip_address\": \"10.99.14.10\", \"mac_address\": null}','2026-12-04 05:32:55','2026-12-04 12:32:54','2026-12-04 12:32:54'),(81,2,'delete','hosts',11,'{\"hostname\": \"test-node-d5d8e\", \"ip_address\": \"10.99.14.10\"}','2026-12-04 05:32:55','2026-12-04 12:32:54','2026-12-04 12:32:54'),(82,2,'create','backup_snapshots',7,'{\"snapshot_name\": \"snap-prod-api-gateway-01-20261204_053254-full\", \"size_bytes\": 59127, \"engine\": \"mysqldump\", \"sha256\": \"297524144ee665d0\"}','2026-12-04 05:32:55','2026-12-04 12:32:54','2026-12-04 12:32:54'),(83,1,'update','restore_operations',8,'{\"snapshot_id\": 7, \"snapshot_name\": \"snap-prod-api-gateway-01-20261204_053254-full\", \"status\": \"success\"}','2026-12-04 05:32:56','2026-12-04 12:32:56','2026-12-04 12:32:56'),(84,2,'create','scan_results',8,'{\"target_url\": \"http://127.0.0.1:19999\", \"scan_type\": \"sensitive_files\", \"vulnerabilities\": 0, \"cvss_max\": \"0.0\"}','2026-12-04 05:33:01','2026-12-04 12:33:00','2026-12-04 12:33:00'),(85,1,'delete','firewall_blacklist',10,'{\"action\": \"unisolate\", \"target\": \"198.51.100.201\", \"reason\": \"Cleanup after Brute-Force E2E test\"}','2026-12-04 05:33:01','2026-12-04 12:33:01','2026-12-04 12:33:01'),(86,1,'delete','firewall_blacklist',11,'{\"action\": \"unisolate\", \"target\": \"198.51.100.205\", \"reason\": \"Cleanup after Chatbot WAF E2E test\"}','2026-12-04 05:33:02','2026-12-04 12:33:02','2026-12-04 12:33:02'),(87,NULL,'create','users',16,'{\"event\": \"public_register\", \"username\": \"cust_a91f8b\", \"role\": \"customer\"}','2026-12-04 05:40:59','2026-12-04 12:40:59','2026-12-04 12:40:59'),(88,4,'create','orders',1007,'{\"product_id\": 1, \"quantity\": 2, \"total\": \"9.000.000 VNĐ\"}','2026-12-04 05:40:59','2026-12-04 12:40:59','2026-12-04 12:40:59'),(89,2,'create','hosts',12,'{\"hostname\": \"test-node-460db\", \"ip_address\": \"10.99.71.10\", \"mac_address\": null}','2026-12-04 05:40:59','2026-12-04 12:40:59','2026-12-04 12:40:59'),(90,2,'delete','hosts',12,'{\"hostname\": \"test-node-460db\", \"ip_address\": \"10.99.71.10\"}','2026-12-04 05:40:59','2026-12-04 12:40:59','2026-12-04 12:40:59'),(91,2,'create','backup_snapshots',8,'{\"snapshot_name\": \"snap-prod-api-gateway-01-20261204_054059-full\", \"size_bytes\": 61170, \"engine\": \"mysqldump\", \"sha256\": \"69b36b603fff560c\"}','2026-12-04 05:40:59','2026-12-04 12:40:59','2026-12-04 12:40:59'),(92,1,'update','restore_operations',9,'{\"snapshot_id\": 8, \"snapshot_name\": \"snap-prod-api-gateway-01-20261204_054059-full\", \"status\": \"success\"}','2026-12-04 05:41:01','2026-12-04 12:41:00','2026-12-04 12:41:00'),(93,2,'create','scan_results',9,'{\"target_url\": \"http://127.0.0.1:19999\", \"scan_type\": \"sensitive_files\", \"vulnerabilities\": 0, \"cvss_max\": \"0.0\"}','2026-12-04 05:41:05','2026-12-04 12:41:05','2026-12-04 12:41:05'),(94,1,'delete','firewall_blacklist',12,'{\"action\": \"unisolate\", \"target\": \"198.51.100.201\", \"reason\": \"Cleanup after Brute-Force E2E test\"}','2026-12-04 05:41:06','2026-12-04 12:41:05','2026-12-04 12:41:05'),(95,1,'delete','firewall_blacklist',13,'{\"action\": \"unisolate\", \"target\": \"198.51.100.205\", \"reason\": \"Cleanup after Chatbot WAF E2E test\"}','2026-12-04 05:41:07','2026-12-04 12:41:06','2026-12-04 12:41:06');
/*!40000 ALTER TABLE `audit_logs` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `backup_snapshots`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `backup_snapshots` (
  `id` int NOT NULL AUTO_INCREMENT,
  `host_id` int NOT NULL,
  `snapshot_name` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `snapshot_type` enum('full','incremental') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `location` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `size_bytes` bigint NOT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `verified_at` datetime DEFAULT NULL,
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  KEY `ix_backup_snapshots_host_created` (`host_id`,`created_at`),
  KEY `ix_backup_snapshots_snapshot_name` (`snapshot_name`),
  KEY `ix_backup_snapshots_created_at` (`created_at`),
  KEY `ix_backup_snapshots_host_id` (`host_id`),
  KEY `ix_backup_snapshots_snapshot_type` (`snapshot_type`),
  KEY `ix_backup_snapshots_id` (`id`),
  CONSTRAINT `backup_snapshots_ibfk_1` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=9 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `backup_snapshots` WRITE;
/*!40000 ALTER TABLE `backup_snapshots` DISABLE KEYS */;
INSERT INTO `backup_snapshots` VALUES (1,1,'snap-prod-api-20261116-full','full','/var/backups/snapshots/prod-api-full.tar.gz',1073741824,'2026-11-16 21:33:30','2026-11-16 14:33:31','2026-11-16 21:33:30'),(2,1,'snap-prod-api-gateway-01-20261201_075639-full','full','C:\\Users\\admin\\Downloads\\ĐA\\automation\\backups\\snap-prod-api-gateway-01-20261201_075639-full.sql',45152,'2026-12-01 07:56:40','2026-12-01 07:56:40','2026-12-01 14:56:39'),(3,1,'snap-prod-api-gateway-01-20261203_144151-full','full','C:\\Users\\admin\\Downloads\\ĐA\\automation\\backups\\snap-prod-api-gateway-01-20261203_144151-full.sql',47793,'2026-12-03 14:41:52','2026-12-03 14:41:52','2026-12-03 21:41:52'),(4,1,'snap-prod-api-gateway-01-20261203_145204-full','full','C:\\Users\\admin\\Downloads\\ĐA\\automation\\backups\\snap-prod-api-gateway-01-20261203_145204-full.sql',52411,'2026-12-03 14:52:05','2026-12-03 14:52:05','2026-12-03 21:52:04'),(5,1,'snap-prod-api-gateway-01-20261203_145938-full','full','C:\\Users\\admin\\Downloads\\ĐA\\automation\\backups\\snap-prod-api-gateway-01-20261203_145938-full.sql',55266,'2026-12-03 14:59:39','2026-12-03 14:59:39','2026-12-03 21:59:38'),(6,1,'snap-prod-api-gateway-01-20261203_212044-full','full','C:\\Users\\admin\\Downloads\\ĐA\\automation\\backups\\snap-prod-api-gateway-01-20261203_212044-full.sql',57103,'2026-12-03 21:20:44','2026-12-03 21:20:44','2026-12-04 04:20:44'),(7,1,'snap-prod-api-gateway-01-20261204_053254-full','full','C:\\Users\\admin\\Downloads\\ĐA\\automation\\backups\\snap-prod-api-gateway-01-20261204_053254-full.sql',59127,'2026-12-04 05:32:55','2026-12-04 05:32:55','2026-12-04 12:32:54'),(8,1,'snap-prod-api-gateway-01-20261204_054059-full','full','C:\\Users\\admin\\Downloads\\ĐA\\automation\\backups\\snap-prod-api-gateway-01-20261204_054059-full.sql',61170,'2026-12-04 05:40:59','2026-12-04 05:40:59','2026-12-04 12:40:59');
/*!40000 ALTER TABLE `backup_snapshots` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `config_files`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `config_files` (
  `id` int NOT NULL AUTO_INCREMENT,
  `host_id` int NOT NULL,
  `path` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `content` text CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_config_files_host_path` (`host_id`,`path`),
  KEY `ix_config_files_path` (`path`),
  KEY `ix_config_files_created_at` (`created_at`),
  KEY `ix_config_files_host_id` (`host_id`),
  KEY `ix_config_files_id` (`id`),
  CONSTRAINT `config_files_ibfk_1` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=5 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `config_files` WRITE;
/*!40000 ALTER TABLE `config_files` DISABLE KEYS */;
INSERT INTO `config_files` VALUES (1,1,'/etc/nginx/conf.d/secops-proxy.conf','location /api/ {\n  proxy_pass http://backend:8000/api/;\n  proxy_set_header X-Real-IP $remote_addr;\n  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n}','2026-12-01 14:54:59','2026-12-01 14:54:59'),(2,2,'/etc/mysql/conf.d/utf8mb4.cnf','[mysqld]\ncharacter-set-server=utf8mb4\ncollation-server=utf8mb4_unicode_ci\nmax_connections=200','2026-12-01 14:54:59','2026-12-01 14:54:59');
/*!40000 ALTER TABLE `config_files` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `domains`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `domains` (
  `id` int NOT NULL AUTO_INCREMENT,
  `name` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  UNIQUE KEY `ix_domains_name` (`name`),
  KEY `ix_domains_created_at` (`created_at`),
  KEY `ix_domains_id` (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=2 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `domains` WRITE;
/*!40000 ALTER TABLE `domains` DISABLE KEYS */;
INSERT INTO `domains` VALUES (1,'secops-client.local','2026-11-16 21:33:30','2026-11-16 21:33:30');
/*!40000 ALTER TABLE `domains` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `firewall_blacklist`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `firewall_blacklist` (
  `id` int NOT NULL AUTO_INCREMENT,
  `ip_address` varchar(45) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `reason` text CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `added_at` datetime NOT NULL DEFAULT (now()),
  `expires_at` datetime DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  KEY `ix_firewall_blacklist_id` (`id`),
  KEY `ix_firewall_blacklist_ip_expires` (`ip_address`,`expires_at`),
  KEY `ix_firewall_blacklist_expires_at` (`expires_at`),
  KEY `ix_firewall_blacklist_created_at` (`created_at`),
  KEY `ix_firewall_blacklist_ip_address` (`ip_address`),
  KEY `ix_firewall_blacklist_added_at` (`added_at`)
) ENGINE=InnoDB AUTO_INCREMENT=14 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `firewall_blacklist` WRITE;
/*!40000 ALTER TABLE `firewall_blacklist` DISABLE KEYS */;
/*!40000 ALTER TABLE `firewall_blacklist` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `hosts`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `hosts` (
  `id` int NOT NULL AUTO_INCREMENT,
  `hostname` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `ip_address` varchar(45) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `mac_address` varchar(17) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  UNIQUE KEY `ix_hosts_hostname` (`hostname`),
  UNIQUE KEY `ix_hosts_ip_address` (`ip_address`),
  KEY `ix_hosts_mac_address` (`mac_address`),
  KEY `ix_hosts_ip_mac` (`ip_address`,`mac_address`),
  KEY `ix_hosts_id` (`id`),
  KEY `ix_hosts_created_at` (`created_at`)
) ENGINE=InnoDB AUTO_INCREMENT=13 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `hosts` WRITE;
/*!40000 ALTER TABLE `hosts` DISABLE KEYS */;
INSERT INTO `hosts` VALUES (1,'prod-api-gateway-01','192.168.10.10','00:1a:2b:3c:4d:5e','2026-11-16 21:33:30','2026-11-16 21:33:30'),(2,'prod-mysql-db-01','192.168.10.20','00:1a:2b:3c:4d:5f','2026-11-16 21:33:30','2026-11-16 21:33:30'),(3,'client-web-portal-01','10.10.0.15','aa:bb:cc:dd:ee:01','2026-11-16 21:33:30','2026-11-16 21:33:30');
/*!40000 ALTER TABLE `hosts` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `incidents`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `incidents` (
  `id` int NOT NULL AUTO_INCREMENT,
  `title` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `description` text CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `severity` enum('low','medium','high','critical') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `status` enum('open','investigating','resolved','closed') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `reported_at` datetime NOT NULL DEFAULT (now()),
  `resolved_at` datetime DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  KEY `ix_incidents_status_severity` (`status`,`severity`),
  KEY `ix_incidents_status` (`status`),
  KEY `ix_incidents_reported_at` (`reported_at`),
  KEY `ix_incidents_title` (`title`),
  KEY `ix_incidents_severity` (`severity`),
  KEY `ix_incidents_created_at` (`created_at`),
  KEY `ix_incidents_id` (`id`),
  KEY `ix_incidents_resolved_at` (`resolved_at`)
) ENGINE=InnoDB AUTO_INCREMENT=4 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `incidents` WRITE;
/*!40000 ALTER TABLE `incidents` DISABLE KEYS */;
INSERT INTO `incidents` VALUES (1,'Rà soát lộ tệp cấu hình .env & phân quyền IDOR trên Web Client','Khởi tạo phiếu kiểm tra an ninh định kỳ cho đội ngũ Dev','high','open','2026-11-16 14:33:31',NULL,'2026-11-16 21:33:30','2026-11-16 21:33:30'),(2,'Phát hiện 3 lỗ hổng trên http://localhost:8000 (CVSS 8.1)','Hoàn tất quét bề mặt tấn công (ALL) trên http://localhost:8000: Phát hiện 3 lỗ hổng bảo mật (Điểm CVSS v3.1 cao nhất: 8.1).','high','open','2026-11-16 14:41:12',NULL,'2026-11-16 21:41:11','2026-11-16 21:41:11'),(3,'Phát hiện 3 lỗ hổng trên http://localhost:8000 (CVSS 9.1)','Hoàn tất quét bề mặt tấn công (ALL) trên http://localhost:8000: Phát hiện 3 lỗ hổng bảo mật (Điểm CVSS v3.1 cao nhất: 9.1).','critical','open','2026-11-20 17:48:19',NULL,'2026-11-21 00:48:19','2026-11-21 00:48:19');
/*!40000 ALTER TABLE `incidents` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `ip_allocations`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `ip_allocations` (
  `id` int NOT NULL AUTO_INCREMENT,
  `ip_address` varchar(45) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `mac_address` varchar(17) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `hostname` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `is_assigned` tinyint(1) NOT NULL,
  `leased_until` datetime DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  UNIQUE KEY `ix_ip_allocations_ip_address` (`ip_address`),
  KEY `ix_ip_allocations_mac_address` (`mac_address`),
  KEY `ix_ip_allocations_created_at` (`created_at`),
  KEY `ix_ip_allocations_mac_assigned` (`mac_address`,`is_assigned`),
  KEY `ix_ip_allocations_id` (`id`),
  KEY `ix_ip_allocations_leased_until` (`leased_until`),
  KEY `ix_ip_allocations_hostname` (`hostname`),
  KEY `ix_ip_allocations_is_assigned` (`is_assigned`)
) ENGINE=InnoDB AUTO_INCREMENT=7 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `ip_allocations` WRITE;
/*!40000 ALTER TABLE `ip_allocations` DISABLE KEYS */;
INSERT INTO `ip_allocations` VALUES (1,'192.168.10.10','00:1a:2b:3c:4d:5e','prod-api-gateway-01',1,'2026-12-31 07:55:00','2026-12-01 14:54:59','2026-12-01 14:54:59'),(2,'192.168.10.20','00:1a:2b:3c:4d:5f','prod-mysql-db-01',1,'2026-12-31 07:55:00','2026-12-01 14:54:59','2026-12-01 14:54:59'),(3,'10.10.0.15','aa:bb:cc:dd:ee:01','client-web-portal-01',1,'2026-12-31 07:55:00','2026-12-01 14:54:59','2026-12-01 14:54:59'),(4,'192.168.10.50',NULL,NULL,0,NULL,'2026-12-01 14:54:59','2026-12-01 14:54:59');
/*!40000 ALTER TABLE `ip_allocations` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `login_attempts`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `login_attempts` (
  `id` int NOT NULL AUTO_INCREMENT,
  `ip_address` varchar(45) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `username` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `endpoint` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `succeeded` tinyint(1) NOT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  KEY `ix_login_attempts_id` (`id`),
  KEY `ix_login_attempts_username` (`username`),
  KEY `ix_login_attempts_ip_address` (`ip_address`),
  KEY `ix_login_attempts_ip_created` (`ip_address`,`created_at`),
  KEY `ix_login_attempts_succeeded` (`succeeded`),
  KEY `ix_login_attempts_created_at` (`created_at`)
) ENGINE=InnoDB AUTO_INCREMENT=70 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `login_attempts` WRITE;
/*!40000 ALTER TABLE `login_attempts` DISABLE KEYS */;
INSERT INTO `login_attempts` VALUES (1,'127.0.0.1','viewer','/api/v1/auth/login',1,'2026-12-01 14:55:00'),(2,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-01 14:55:00'),(3,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-01 14:55:01'),(4,'127.0.0.1','dev_sec','/api/v1/auth/login',1,'2026-12-01 14:55:01'),(5,'127.0.0.1','viewer','/api/v1/auth/login',1,'2026-12-01 14:55:41'),(6,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-01 14:55:41'),(7,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-01 14:55:41'),(8,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-01 14:55:41'),(9,'127.0.0.1','dev_sec','/api/v1/auth/login',1,'2026-12-01 14:55:41'),(10,'127.0.0.1','viewer','/api/v1/auth/login',1,'2026-12-01 14:56:39'),(11,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-01 14:56:39'),(12,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-01 14:56:39'),(13,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-01 14:56:39'),(14,'127.0.0.1','dev_sec','/api/v1/auth/login',1,'2026-12-01 14:56:39'),(15,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-01 14:57:56'),(17,'127.0.0.1','viewer','/api/v1/auth/login',1,'2026-12-03 21:39:22'),(18,'127.0.0.1','viewer','/api/v1/auth/login',1,'2026-12-03 21:39:51'),(19,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-03 21:40:15'),(20,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-03 21:43:06'),(21,'127.0.0.1','viewer','/api/v1/auth/login',1,'2026-12-03 21:52:04'),(22,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-03 21:52:04'),(23,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-03 21:52:04'),(24,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-03 21:52:04'),(25,'127.0.0.1','dev_sec','/api/v1/auth/login',1,'2026-12-03 21:52:04'),(26,'127.0.0.1','viewer','/api/v1/auth/login',1,'2026-12-03 21:57:29'),(27,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-03 21:57:47'),(28,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-03 22:02:18'),(29,'127.0.0.1','minhthu_corp','/api/v1/auth/login',1,'2026-12-03 22:02:45'),(30,'127.0.0.1','viewer','/api/v1/auth/login',1,'2026-12-03 21:20:44'),(31,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-03 21:20:44'),(32,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-03 21:20:44'),(33,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-03 21:20:44'),(34,'127.0.0.1','dev_sec','/api/v1/auth/login',1,'2026-12-03 21:20:44'),(40,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-03 21:20:50'),(41,'127.0.0.1','viewer','/api/v1/auth/login',1,'2026-12-04 05:32:54'),(42,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-04 05:32:54'),(43,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-04 05:32:55'),(44,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-04 05:32:55'),(45,'127.0.0.1','dev_sec','/api/v1/auth/login',1,'2026-12-04 05:32:55'),(51,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-04 05:33:01'),(52,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-04 05:33:01'),(53,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-04 05:33:01'),(54,'127.0.0.1','viewer','/api/v1/auth/login',1,'2026-12-04 05:40:59'),(55,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-04 05:40:59'),(56,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-04 05:40:59'),(57,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-04 05:40:59'),(58,'127.0.0.1','dev_sec','/api/v1/auth/login',1,'2026-12-04 05:40:59'),(64,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-04 05:41:06'),(65,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-04 05:41:06'),(66,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-04 05:41:06'),(67,'127.0.0.1','khachhang_an','/api/v1/auth/login',1,'2026-12-04 05:41:07'),(68,'127.0.0.1','viewer','/api/v1/auth/login',1,'2026-12-04 05:41:07'),(69,'127.0.0.1','admin','/api/v1/auth/login',1,'2026-12-04 05:41:07');
/*!40000 ALTER TABLE `login_attempts` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `orders`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `orders` (
  `id` int NOT NULL AUTO_INCREMENT,
  `user_id` int DEFAULT NULL,
  `product_id` int DEFAULT NULL,
  `customer_name` varchar(150) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `product_name` varchar(200) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `quantity` int NOT NULL,
  `total_display` varchar(80) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `status` varchar(80) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `card_masked` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `is_sensitive` tinyint(1) NOT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  KEY `ix_orders_product_id` (`product_id`),
  KEY `ix_orders_user_created` (`user_id`,`created_at`),
  KEY `ix_orders_is_sensitive` (`is_sensitive`),
  KEY `ix_orders_status` (`status`),
  KEY `ix_orders_id` (`id`),
  KEY `ix_orders_user_id` (`user_id`),
  KEY `ix_orders_created_at` (`created_at`),
  CONSTRAINT `orders_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL,
  CONSTRAINT `orders_ibfk_2` FOREIGN KEY (`product_id`) REFERENCES `products` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB AUTO_INCREMENT=1008 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `orders` WRITE;
/*!40000 ALTER TABLE `orders` DISABLE KEYS */;
INSERT INTO `orders` VALUES (101,4,1,'Nguyễn Văn An','Máy chủ Cloud Doanh nghiệp NVMe',1,'4.500.000 VNĐ','Đã thanh toán','4111-xxxx-xxxx-1234',0,'2026-12-01 14:54:59','2026-12-04 12:40:59'),(102,4,2,'Nguyễn Văn An','Chứng chỉ Bảo mật SSL/TLS Wildcard',1,'2.800.000 VNĐ','Đang kích hoạt','4111-xxxx-xxxx-1234',0,'2026-12-03 21:52:01','2026-12-04 12:40:59'),(103,9,5,'Phạm Minh Thư (TechNova)','Tường lửa Ứng dụng Web (WAF) & Chống DDoS',2,'6.400.000 VNĐ','Đã thanh toán','4242-xxxx-xxxx-5678',0,'2026-12-03 21:52:01','2026-12-04 12:40:59'),(104,10,7,'Võ Hoàng Nam (SaigonLog)','Cụm Cơ sở Dữ liệu MySQL Dự phòng (HA)',1,'5.200.000 VNĐ','Đã xác nhận','5105-xxxx-xxxx-8812',0,'2026-12-03 21:52:01','2026-12-04 12:40:59'),(105,11,4,'Trần Lan Anh (VinaPay)','Dịch vụ Sao lưu & Khôi phục Dữ liệu (Cloud Backup)',1,'1.900.000 VNĐ','Đã thanh toán','4012-xxxx-xxxx-3349',0,'2026-12-03 21:52:01','2026-12-04 12:40:59'),(999,5,3,'[MẬT] Tập đoàn Tài chính Sao Việt (Khách hàng VIP)','Hợp đồng Thuê Hạ tầng Lõi & Cổng API Nội bộ',1,'480.000.000 VNĐ','Đang vận hành (Dữ liệu hạn chế)','5500-xxxx-xxxx-9999 | REF=VIP-CONTRACT-2026',1,'2026-12-01 14:54:59','2026-12-01 14:54:59');
/*!40000 ALTER TABLE `orders` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `products`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `products` (
  `id` int NOT NULL AUTO_INCREMENT,
  `name` varchar(200) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `category` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `price_vnd` bigint NOT NULL,
  `price_display` varchar(80) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `stock_label` varchar(80) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `description` text CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `is_active` tinyint(1) NOT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  KEY `ix_products_category` (`category`),
  KEY `ix_products_id` (`id`),
  KEY `ix_products_is_active` (`is_active`),
  KEY `ix_products_created_at` (`created_at`),
  KEY `ix_products_name` (`name`)
) ENGINE=InnoDB AUTO_INCREMENT=9 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `products` WRITE;
/*!40000 ALTER TABLE `products` DISABLE KEYS */;
INSERT INTO `products` VALUES (1,'Máy chủ Cloud Doanh nghiệp NVMe','Hạ tầng Cloud',4500000,'4.500.000 VNĐ/tháng','Sẵn sàng','Cung cấp 16 vCPU, 64GB RAM, 500GB SSD NVMe tốc độ cao, 1 IP tĩnh riêng, băng thông không giới hạn, chống DDoS cơ bản và cam kết Uptime 99.99%.',1,'2026-12-01 14:54:59','2026-12-04 12:40:58'),(2,'Chứng chỉ Bảo mật SSL/TLS Wildcard','Chứng chỉ Bảo mật',2800000,'2.800.000 VNĐ/năm','Sẵn sàng','Cấp phát chứng chỉ HTTPS mã hóa 256-bit cho 1 tên miền chính và không giới hạn tên miền phụ (*.domain.vn), hỗ trợ cài đặt miễn phí và tự động gia hạn.',1,'2026-12-01 14:54:59','2026-12-04 12:40:58'),(3,'Thiết bị Tường lửa Thế hệ mới (NGFW)','Thiết bị Mạng',38000000,'38.000.000 VNĐ','Còn 5 thiết bị','Bàn giao thiết bị tường lửa vật lý băng thông 10Gbps tích hợp lọc gói tin sâu, ngăn chặn xâm nhập IPS/IDS, VPN cho 200 nhân sự và bảo hành tận nơi 36 tháng.',1,'2026-12-01 14:54:59','2026-12-04 12:40:58'),(4,'Dịch vụ Sao lưu & Khôi phục Dữ liệu (Cloud Backup)','Sao lưu & Phục hồi',1900000,'1.900.000 VNĐ/tháng','Sẵn sàng','Cung cấp 1TB lưu trữ độc lập, tự động sao lưu CSDL & máy chủ hàng ngày kèm mã kiểm tra toàn vẹn SHA-256, lưu giữ 30 bản gần nhất và phục hồi sự cố trong 15 phút.',1,'2026-12-01 14:54:59','2026-12-04 12:40:58'),(5,'Tường lửa Ứng dụng Web (WAF) & Chống DDoS','Bảo mật Web',3200000,'3.200.000 VNĐ/tháng','Sẵn sàng','Bảo vệ tối đa 5 Website/API khỏi SQL Injection, XSS, bot tấn công DDoS tầng ứng dụng và hỗ trợ bật Vá ảo (Virtual Patching) khóa lỗ hổng trong 5 phút.',1,'2026-12-03 21:52:01','2026-12-04 12:40:59'),(6,'Dịch vụ Giám sát An ninh SOC 24/7','Vận hành SOC',6500000,'6.500.000 VNĐ/tháng','Sẵn sàng','Kỹ sư an ninh theo dõi hệ thống 24/7 cho tối đa 20 máy chủ, cảnh báo tức thời theo thang điểm CVSS v3.1, tự động cô lập IP tấn công và gửi báo cáo sự cố hàng tháng.',1,'2026-12-03 21:52:01','2026-12-04 12:40:59'),(7,'Cụm Cơ sở Dữ liệu MySQL Dự phòng (HA)','Cơ sở Dữ liệu',5200000,'5.200.000 VNĐ/tháng','Sẵn sàng','Triển khai cụm 2 máy chủ MySQL 8.0 chạy song song (Chính – Dự phòng), 8 vCPU, 32GB RAM/nút, tự động chuyển mạch khi gặp lỗi, mã hóa kết nối TLS và tối ưu truy vấn.',1,'2026-12-03 21:52:01','2026-12-04 12:40:59'),(8,'Dịch vụ Kiểm thử & Đánh giá Bảo mật Web/API','Kiểm định Bảo mật',12000000,'12.000.000 VNĐ/gói','Đặt lịch ngay','Rà soát toàn diện 1 ứng dụng Web/API theo chuẩn OWASP, kiểm thử xâm nhập thủ công, bàn giao báo cáo phân tích lỗ hổng kèm hướng dẫn vá lỗi và kiểm tra lại miễn phí 1 lần.',1,'2026-12-03 21:52:01','2026-12-04 12:40:59');
/*!40000 ALTER TABLE `products` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `remediation_tickets`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `remediation_tickets` (
  `id` int NOT NULL AUTO_INCREMENT,
  `incident_id` int NOT NULL,
  `ticket_id` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `description` text CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `status` varchar(50) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `assigned_to` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  UNIQUE KEY `ix_remediation_tickets_ticket_id` (`ticket_id`),
  KEY `ix_remediation_tickets_id` (`id`),
  KEY `ix_remediation_tickets_status` (`status`),
  KEY `ix_remediation_tickets_incident_id` (`incident_id`),
  KEY `ix_remediation_tickets_created_at` (`created_at`),
  KEY `ix_remediation_tickets_assigned_to` (`assigned_to`),
  CONSTRAINT `remediation_tickets_ibfk_1` FOREIGN KEY (`incident_id`) REFERENCES `incidents` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=9 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `remediation_tickets` WRITE;
/*!40000 ALTER TABLE `remediation_tickets` DISABLE KEYS */;
INSERT INTO `remediation_tickets` VALUES (1,1,'SEC-1116-ENV1','[OWASP A05 | CVSS 9.1] Khóa truy cập công khai tệp /.env và /.git/config trên Web Client','open','dev_sec (DevSecOps Team)','2026-11-16 21:33:30','2026-11-16 21:33:30'),(2,1,'SEC-1116-IDOR','[OWASP A01 | CVSS 8.1] Bổ sung kiểm tra quyền sở hữu đơn hàng tại /api/v1/client/orders/{id}','open','dev_sec (DevSecOps Team)','2026-11-16 21:33:30','2026-11-16 21:33:30'),(6,3,'SEC-1121-3BA9','[OWASP A05 - Security Misconfiguration (.env / .git) | CVSS 9.1] Sensitive Data Exposure - Lộ tệp cấu hình .env tại http://localhost:8000/.env (HTTP 200 OK).','open','dev_sec (DevSecOps Team)','2026-11-21 00:48:19','2026-11-21 00:48:19'),(7,3,'SEC-1121-DD78','[OWASP A05 - Security Misconfiguration (.env / .git) | CVSS 7.5] Security Misconfiguration - Lộ thư mục quản lý mã nguồn .git tại http://localhost:8000/.git/config (HTTP 200 OK).','open','dev_sec (DevSecOps Team)','2026-11-21 00:48:19','2026-11-21 00:48:19'),(8,3,'SEC-1121-2495','[OWASP A01 - Broken Object Level Authorization (BOLA/IDOR) | CVSS 8.1] API /api/v1/client/orders/999 cho phép truy xuất trái phép thông tin đơn hàng VIP #999 mà không kiểm tra chủ sở hữu phiên đăng nhập (BOLA/IDOR).','open','dev_sec (DevSecOps Team)','2026-11-21 00:48:19','2026-12-03 21:58:15');
/*!40000 ALTER TABLE `remediation_tickets` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `restore_operations`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `restore_operations` (
  `id` int NOT NULL AUTO_INCREMENT,
  `backup_snapshot_id` int NOT NULL,
  `host_id` int NOT NULL,
  `status` enum('pending','in_progress','success','failed') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `start_time` datetime NOT NULL DEFAULT (now()),
  `end_time` datetime DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  KEY `ix_restore_operations_host_id` (`host_id`),
  KEY `ix_restore_operations_status` (`status`),
  KEY `ix_restore_operations_id` (`id`),
  KEY `ix_restore_operations_start_time` (`start_time`),
  KEY `ix_restore_operations_backup_snapshot_id` (`backup_snapshot_id`),
  KEY `ix_restore_operations_created_at` (`created_at`),
  KEY `ix_restore_operations_host_status` (`host_id`,`status`),
  CONSTRAINT `restore_operations_ibfk_1` FOREIGN KEY (`backup_snapshot_id`) REFERENCES `backup_snapshots` (`id`) ON DELETE CASCADE,
  CONSTRAINT `restore_operations_ibfk_2` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=10 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `restore_operations` WRITE;
/*!40000 ALTER TABLE `restore_operations` DISABLE KEYS */;
INSERT INTO `restore_operations` VALUES (3,2,1,'success','2026-12-01 07:56:40','2026-12-01 07:56:41','2026-12-01 14:56:39','2026-12-01 14:56:41'),(4,3,1,'success','2026-12-03 14:41:53','2026-12-03 14:41:55','2026-12-03 21:41:53','2026-12-03 21:41:54'),(5,4,1,'success','2026-12-03 14:52:05','2026-12-03 14:52:06','2026-12-03 21:52:04','2026-12-03 21:52:05'),(6,5,1,'success','2026-12-03 14:59:39','2026-12-03 14:59:40','2026-12-03 21:59:38','2026-12-03 21:59:40'),(7,6,1,'success','2026-12-03 21:20:44','2026-12-03 21:20:46','2026-12-04 04:20:44','2026-12-04 04:20:45'),(8,7,1,'success','2026-12-04 05:32:55','2026-12-04 05:32:56','2026-12-04 12:32:54','2026-12-04 12:32:56'),(9,8,1,'success','2026-12-04 05:41:00','2026-12-04 05:41:01','2026-12-04 12:40:59','2026-12-04 12:41:00');
/*!40000 ALTER TABLE `restore_operations` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `scan_results`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `scan_results` (
  `id` int NOT NULL AUTO_INCREMENT,
  `target_url` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `scan_type` varchar(50) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `risk_level` varchar(20) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `cvss_score` varchar(10) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `cvss_vector` varchar(120) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `findings_summary` text CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `findings_json` text CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `scanned_by` varchar(50) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  KEY `ix_scan_results_id` (`id`),
  KEY `ix_scan_results_risk_level` (`risk_level`),
  KEY `ix_scan_results_created_at` (`created_at`),
  KEY `ix_scan_results_target_url` (`target_url`),
  KEY `ix_scan_results_scan_type` (`scan_type`)
) ENGINE=InnoDB AUTO_INCREMENT=10 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `scan_results` WRITE;
/*!40000 ALTER TABLE `scan_results` DISABLE KEYS */;
INSERT INTO `scan_results` VALUES (2,'http://localhost:8000','all','critical','9.1','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N','Hoàn tất quét bề mặt tấn công (ALL) trên http://localhost:8000: Phát hiện 3 lỗ hổng bảo mật (Điểm CVSS v3.1 cao nhất: 9.1).','[{\"category\": \"OWASP A05 - Security Misconfiguration (.env / .git)\", \"target\": \"/.env\", \"status\": \"VULNERABLE (Phát hiện lộ lọt)\", \"severity\": \"critical\", \"cvss_score\": \"9.1\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N\", \"detail\": \"Sensitive Data Exposure - Lộ tệp cấu hình .env tại http://localhost:8000/.env (HTTP 200 OK).\"}, {\"category\": \"OWASP A05 - Security Misconfiguration (.env / .git)\", \"target\": \"/.git/config\", \"status\": \"VULNERABLE (Phát hiện lộ lọt)\", \"severity\": \"high\", \"cvss_score\": \"7.5\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N\", \"detail\": \"Security Misconfiguration - Lộ thư mục quản lý mã nguồn .git tại http://localhost:8000/.git/config (HTTP 200 OK).\"}, {\"category\": \"OWASP A01 - Broken Object Level Authorization (BOLA/IDOR)\", \"target\": \"/api/v1/client/orders/999\", \"status\": \"VULNERABLE (Phát hiện vượt quyền IDOR)\", \"severity\": \"high\", \"cvss_score\": \"8.1\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N\", \"detail\": \"API /api/v1/client/orders/999 cho phép truy xuất trái phép thông tin đơn hàng VIP #999 mà không kiểm tra chủ sở hữu phiên đăng nhập (BOLA/IDOR).\"}, {\"category\": \"Attack Surface - Subdomain Reconnaissance\", \"target\": \"secops-client.local\", \"status\": \"DISCOVERED (3 Subdomains)\", \"severity\": \"medium\", \"cvss_score\": \"5.3\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N\", \"detail\": \"Phát hiện 3 tên miền phụ hoạt động: api.secops-client.local, dev.secops-client.local (tiềm ẩn Shadow IT), admin.secops-client.local.\"}]','SOC Scanner Engine','2026-11-21 00:48:19'),(3,'http://127.0.0.1:19999','sensitive_files','low','0.0','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N','Hoàn tất quét thực tế (SENSITIVE_FILES) trên http://127.0.0.1:19999: Phát hiện 0 lỗ hổng (CVSS v3.1 tối đa: 0.0).','[{\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.env\", \"status\": \"UNREACHABLE\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Không thể kết nối tới http://127.0.0.1:19999/api/v1/client/exposed-env: ConnectError.\"}, {\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.git/config\", \"status\": \"UNREACHABLE\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Không thể kết nối tới http://127.0.0.1:19999/api/v1/client/exposed-git: ConnectError.\"}]','dev_sec','2026-12-01 14:56:45'),(4,'http://127.0.0.1:8000','all','medium','5.3','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N','Hoàn tất quét thực tế (ALL) trên http://127.0.0.1:8000: Phát hiện 0 lỗ hổng (CVSS v3.1 tối đa: 5.3).','[{\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.env\", \"status\": \"PATCHED (HTTP 403)\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Đường dẫn /.env đã bị từ chối (HTTP 403 Forbidden).\"}, {\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.git/config\", \"status\": \"PATCHED (HTTP 403)\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Đường dẫn /.git/config đã bị từ chối (HTTP 403 Forbidden).\"}, {\"category\": \"OWASP A01 - Broken Object Level Authorization (BOLA/IDOR)\", \"target\": \"/api/v1/client/orders/999\", \"status\": \"PATCHED (HTTP 403)\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Điểm cuối /api/v1/client/orders/999 đã được bảo vệ chống truy cập trái phép (HTTP 403).\"}, {\"category\": \"Attack Surface - Subdomain Reconnaissance\", \"target\": \"secops-client.local\", \"status\": \"DISCOVERED (4 Subdomains)\", \"severity\": \"medium\", \"cvss_score\": \"5.3\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N\", \"detail\": \"Phát hiện 4 tên miền phụ cho secops-client.local: api.secops-client.local, portal.secops-client.local, dev.secops-client.local, admin.secops-client.local.\"}]','admin','2026-12-03 21:40:17'),(5,'http://127.0.0.1:19999','sensitive_files','low','0.0','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N','Hoàn tất quét thực tế (SENSITIVE_FILES) trên http://127.0.0.1:19999: Phát hiện 0 lỗ hổng (CVSS v3.1 tối đa: 0.0).','[{\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.env\", \"status\": \"UNREACHABLE\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Không thể kết nối tới http://127.0.0.1:19999/api/v1/client/exposed-env: ConnectError.\"}, {\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.git/config\", \"status\": \"UNREACHABLE\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Không thể kết nối tới http://127.0.0.1:19999/api/v1/client/exposed-git: ConnectError.\"}]','dev_sec','2026-12-03 21:52:10'),(6,'http://127.0.0.1:8000','all','medium','5.3','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N','Hoàn tất quét thực tế (ALL) trên http://127.0.0.1:8000: Phát hiện 0 lỗ hổng (CVSS v3.1 tối đa: 5.3).','[{\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.env\", \"status\": \"PATCHED (HTTP 403)\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Đường dẫn /.env đã bị từ chối (HTTP 403 Forbidden).\"}, {\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.git/config\", \"status\": \"PATCHED (HTTP 403)\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Đường dẫn /.git/config đã bị từ chối (HTTP 403 Forbidden).\"}, {\"category\": \"OWASP A01 - Broken Object Level Authorization (BOLA/IDOR)\", \"target\": \"/api/v1/client/orders/999\", \"status\": \"PATCHED (HTTP 403)\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Điểm cuối /api/v1/client/orders/999 đã được bảo vệ chống truy cập trái phép (HTTP 403).\"}, {\"category\": \"Attack Surface - Subdomain Reconnaissance\", \"target\": \"secops-client.local\", \"status\": \"DISCOVERED (4 Subdomains)\", \"severity\": \"medium\", \"cvss_score\": \"5.3\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N\", \"detail\": \"Phát hiện 4 tên miền phụ cho secops-client.local: api.secops-client.local, portal.secops-client.local, dev.secops-client.local, admin.secops-client.local.\"}]','admin','2026-12-03 21:57:48'),(7,'http://127.0.0.1:19999','sensitive_files','low','0.0','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N','Hoàn tất quét thực tế (SENSITIVE_FILES) trên http://127.0.0.1:19999: Phát hiện 0 lỗ hổng (CVSS v3.1 tối đa: 0.0).','[{\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.env\", \"status\": \"UNREACHABLE\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Không thể kết nối tới http://127.0.0.1:19999/api/v1/client/exposed-env: ConnectError.\"}, {\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.git/config\", \"status\": \"UNREACHABLE\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Không thể kết nối tới http://127.0.0.1:19999/api/v1/client/exposed-git: ConnectError.\"}]','dev_sec','2026-12-04 04:20:49'),(8,'http://127.0.0.1:19999','sensitive_files','low','0.0','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N','Hoàn tất quét thực tế (SENSITIVE_FILES) trên http://127.0.0.1:19999: Phát hiện 0 lỗ hổng (CVSS v3.1 tối đa: 0.0).','[{\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.env\", \"status\": \"UNREACHABLE\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Không thể kết nối tới http://127.0.0.1:19999/api/v1/client/exposed-env: ConnectError.\"}, {\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.git/config\", \"status\": \"UNREACHABLE\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Không thể kết nối tới http://127.0.0.1:19999/api/v1/client/exposed-git: ConnectError.\"}]','dev_sec','2026-12-04 12:33:00'),(9,'http://127.0.0.1:19999','sensitive_files','low','0.0','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N','Hoàn tất quét thực tế (SENSITIVE_FILES) trên http://127.0.0.1:19999: Phát hiện 0 lỗ hổng (CVSS v3.1 tối đa: 0.0).','[{\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.env\", \"status\": \"UNREACHABLE\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Không thể kết nối tới http://127.0.0.1:19999/api/v1/client/exposed-env: ConnectError.\"}, {\"category\": \"OWASP A05 - Security Misconfiguration\", \"target\": \"/.git/config\", \"status\": \"UNREACHABLE\", \"severity\": \"low\", \"cvss_score\": \"0.0\", \"cvss_vector\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N\", \"detail\": \"Không thể kết nối tới http://127.0.0.1:19999/api/v1/client/exposed-git: ConnectError.\"}]','dev_sec','2026-12-04 12:41:05');
/*!40000 ALTER TABLE `scan_results` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `security_alerts`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `security_alerts` (
  `id` int NOT NULL AUTO_INCREMENT,
  `alert_type` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `severity` enum('low','medium','high','critical') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `description` text CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `source_ip` varchar(45) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `destination_ip` varchar(45) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `cvss_score` varchar(10) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `cvss_vector` varchar(120) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `timestamp` datetime NOT NULL DEFAULT (now()),
  `is_resolved` tinyint(1) NOT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  KEY `ix_security_alerts_src_dst_ip` (`source_ip`,`destination_ip`),
  KEY `ix_security_alerts_id` (`id`),
  KEY `ix_security_alerts_destination_ip` (`destination_ip`),
  KEY `ix_security_alerts_created_at` (`created_at`),
  KEY `ix_security_alerts_severity_created` (`severity`,`created_at`),
  KEY `ix_security_alerts_source_ip` (`source_ip`),
  KEY `ix_security_alerts_timestamp` (`timestamp`),
  KEY `ix_security_alerts_alert_type` (`alert_type`),
  KEY `ix_security_alerts_severity` (`severity`),
  KEY `ix_security_alerts_is_resolved` (`is_resolved`)
) ENGINE=InnoDB AUTO_INCREMENT=24 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `security_alerts` WRITE;
/*!40000 ALTER TABLE `security_alerts` DISABLE KEYS */;
INSERT INTO `security_alerts` VALUES (1,'SQL Injection Attempt','critical','Phát hiện chuỗi payload SQLi tấn công vào cổng API /api/v1/login','1.2.3.45','192.168.10.10','9.8','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','2026-11-16 21:33:30',1,'2026-11-16 21:33:30','2026-11-16 21:33:30'),(2,'SSH Brute Force (Tor Exit Node)','high','Phát hiện hơn 150 lần đăng nhập thất bại liên tiếp từ mạng Tor Exit Node','104.244.76.13','192.168.10.20','8.1','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N','2026-11-16 21:33:30',1,'2026-11-16 21:33:30','2026-11-16 21:33:30'),(3,'Port Scanning Detected','medium','Phát hiện hành vi quét cổng SYN Stealth Scan trên dải mạng DMZ','185.220.101.7','10.10.0.15','5.3','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N','2026-11-16 21:33:30',1,'2026-11-16 21:33:30','2026-11-16 21:33:30'),(6,'Port Security Violation - Rogue Asset','critical','Phat hien thiet bi la quet cong trai phep qua Swagger UI','1.2.3.88','192.168.10.10','9.8','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','2026-11-20 17:46:05',1,'2026-11-21 00:46:05','2026-11-21 19:57:14'),(7,'Sensitive File Exposure (/.env)','critical','Phát hiện truy cập đọc tệp cấu hình nhạy cảm /.env trên Web Client từ IP 127.0.0.1','127.0.0.1','192.168.10.10','9.1','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N','2026-11-20 17:48:19',0,'2026-11-21 00:48:19','2026-11-21 00:48:19'),(8,'Git Repository Exposure (/.git/config)','high','Phát hiện dò quét thư mục mã nguồn /.git/config trên Web Client từ IP 127.0.0.1','127.0.0.1','192.168.10.10','7.5','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N','2026-11-20 17:48:19',0,'2026-11-21 00:48:19','2026-11-21 00:48:19'),(9,'Vulnerability Scan (3 findings)','critical','Hoàn tất quét bề mặt tấn công (ALL) trên http://localhost:8000: Phát hiện 3 lỗ hổng bảo mật (Điểm CVSS v3.1 cao nhất: 9.1).','127.0.0.1','192.168.10.10','9.1','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N','2026-11-20 17:48:19',0,'2026-11-21 00:48:19','2026-11-21 00:48:19'),(10,'Client Web Attack: SQL Injection (Auth Bypass)','critical','Phát hiện tấn công SQL Injection (Auth Bypass) từ trang Web Client (Payload: \' OR 1=1 --)','192.168.14.128','192.168.10.10','9.8','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','2026-11-20 17:50:03',1,'2026-11-21 00:50:03','2026-12-03 15:03:32'),(11,'Port Security Violation - Rogue Asset','critical','Phát hiện thiết bị lạ (Rogue Asset) quét cổng và vi phạm chính sách Port Security','1.2.3.88','192.168.14.1','9.8','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','2026-11-21 19:50:32',1,'2026-11-22 02:50:32','2026-11-21 19:57:14'),(12,'WAF/IDS Signature Violation','critical','Phát hiện payload tấn công chứa chữ ký \'sqlmap\' trên URI /','192.168.2.240','192.168.2.74',NULL,NULL,'2026-11-21 20:49:03',1,'2026-11-22 03:49:03','2026-11-21 20:51:56'),(13,'Port Security Violation - Rogue Asset','critical','Phát hiện thiết bị lạ (Rogue Asset) quét cổng và vi phạm chính sách Port Security','198.51.100.88','192.168.10.10','9.8','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','2026-12-03 14:40:40',1,'2026-12-03 21:40:39','2026-12-03 14:40:41'),(14,'Client Web WAF Alert: SQL Input Filter Violation','critical','WAF chặn yêu cầu bất thường (SQL Input Filter Violation) trên Web Client (Input: \' OR 1=1 --)','192.168.14.128','192.168.10.10','9.8','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','2026-12-03 14:44:02',1,'2026-12-03 21:44:02','2026-12-03 15:03:32'),(15,'Port Security Violation - Rogue Asset','critical','Phát hiện thiết bị lạ (Rogue Asset) quét cổng và vi phạm chính sách Port Security','198.51.100.99','192.168.10.10','9.8','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','2026-12-03 14:58:17',1,'2026-12-03 21:58:16','2026-12-03 14:58:18'),(16,'Client Web WAF Alert: SQL Input Filter Violation','critical','WAF chặn yêu cầu bất thường (SQL Input Filter Violation) trên Web Client (Input: \' OR 1=1 --)','192.168.14.128','192.168.10.10','9.8','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H','2026-12-03 15:03:15',1,'2026-12-03 22:03:14','2026-12-03 15:03:32');
/*!40000 ALTER TABLE `security_alerts` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `service_ports`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `service_ports` (
  `id` int NOT NULL AUTO_INCREMENT,
  `port_number` int NOT NULL,
  `protocol` enum('tcp','udp') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `service_name` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `host_id` int NOT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_service_ports_host_port_proto` (`host_id`,`port_number`,`protocol`),
  KEY `ix_service_ports_port_proto` (`port_number`,`protocol`),
  KEY `ix_service_ports_host_id` (`host_id`),
  KEY `ix_service_ports_port_number` (`port_number`),
  KEY `ix_service_ports_service_name` (`service_name`),
  KEY `ix_service_ports_id` (`id`),
  KEY `ix_service_ports_created_at` (`created_at`),
  CONSTRAINT `service_ports_ibfk_1` FOREIGN KEY (`host_id`) REFERENCES `hosts` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=7 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `service_ports` WRITE;
/*!40000 ALTER TABLE `service_ports` DISABLE KEYS */;
INSERT INTO `service_ports` VALUES (1,443,'tcp','nginx-https',1,'2026-11-16 21:33:30','2026-11-16 21:33:30'),(2,8000,'tcp','fastapi-soc-backend',1,'2026-11-16 21:33:30','2026-11-16 21:33:30'),(3,3306,'tcp','mysql-8.0',2,'2026-11-16 21:33:30','2026-11-16 21:33:30'),(4,3000,'tcp','client-web-portal',3,'2026-11-16 21:33:30','2026-11-16 21:33:30');
/*!40000 ALTER TABLE `service_ports` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `subdomains`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `subdomains` (
  `id` int NOT NULL AUTO_INCREMENT,
  `name` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `domain_id` int NOT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_subdomains_name_domain` (`name`,`domain_id`),
  KEY `ix_subdomains_id` (`id`),
  KEY `ix_subdomains_created_at` (`created_at`),
  KEY `ix_subdomains_name` (`name`),
  KEY `ix_subdomains_domain_id` (`domain_id`),
  CONSTRAINT `subdomains_ibfk_1` FOREIGN KEY (`domain_id`) REFERENCES `domains` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=5 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `subdomains` WRITE;
/*!40000 ALTER TABLE `subdomains` DISABLE KEYS */;
INSERT INTO `subdomains` VALUES (1,'api.secops-client.local',1,'2026-11-16 21:33:30','2026-11-16 21:33:30'),(2,'portal.secops-client.local',1,'2026-11-16 21:33:30','2026-11-16 21:33:30'),(3,'dev.secops-client.local',1,'2026-11-16 21:41:11','2026-11-16 21:41:11'),(4,'admin.secops-client.local',1,'2026-11-16 21:41:11','2026-11-16 21:41:11');
/*!40000 ALTER TABLE `subdomains` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `threat_ip_reputation`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `threat_ip_reputation` (
  `id` int NOT NULL AUTO_INCREMENT,
  `ip_address` varchar(45) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `reputation_score` int NOT NULL,
  `threat_types` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `last_updated` datetime NOT NULL DEFAULT (now()),
  `created_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  UNIQUE KEY `ix_threat_ip_reputation_ip_address` (`ip_address`),
  KEY `ix_threat_ip_score_updated` (`reputation_score`,`last_updated`),
  KEY `ix_threat_ip_reputation_reputation_score` (`reputation_score`),
  KEY `ix_threat_ip_reputation_id` (`id`),
  KEY `ix_threat_ip_reputation_last_updated` (`last_updated`),
  KEY `ix_threat_ip_reputation_created_at` (`created_at`)
) ENGINE=InnoDB AUTO_INCREMENT=4 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `threat_ip_reputation` WRITE;
/*!40000 ALTER TABLE `threat_ip_reputation` DISABLE KEYS */;
INSERT INTO `threat_ip_reputation` VALUES (1,'104.244.76.13',88,'Tor Exit Node, SSH Brute-Force','2026-11-16 21:33:30','2026-11-16 21:33:30'),(2,'185.220.101.7',86,'Tor Exit Node, Port Scanner','2026-11-16 21:33:30','2026-11-16 21:33:30'),(3,'1.2.3.45',92,'AbuseIPDB High Confidence SQLi Bot','2026-11-16 21:33:30','2026-11-16 21:33:30');
/*!40000 ALTER TABLE `threat_ip_reputation` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `users`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `users` (
  `id` int NOT NULL AUTO_INCREMENT,
  `username` varchar(50) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `email` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `full_name` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL,
  `role` varchar(20) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `hashed_password` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `is_active` tinyint(1) NOT NULL,
  `status` enum('active','inactive') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  UNIQUE KEY `ix_users_email` (`email`),
  UNIQUE KEY `ix_users_username` (`username`),
  KEY `ix_users_status` (`status`),
  KEY `ix_users_created_at` (`created_at`),
  KEY `ix_users_id` (`id`),
  KEY `ix_users_role` (`role`),
  KEY `ix_users_is_active` (`is_active`)
) ENGINE=InnoDB AUTO_INCREMENT=17 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `users` WRITE;
/*!40000 ALTER TABLE `users` DISABLE KEYS */;
INSERT INTO `users` VALUES (1,'admin','admin@secops.edu.vn','Đặng Ngọc Phát','admin','pbkdf2_sha256$4e5646b0e013c49f8660f2354449ce38$09bed0758d3785a80a0754c32b87c4cdb0b373b60203a4e313c0044f4bce0b36',1,'active','2026-11-16 21:33:30','2026-11-16 21:33:30'),(2,'dev_sec','dev@secops.edu.vn','Trần Minh Quân','analyst','pbkdf2_sha256$4338ea26370e63bbb250d7a8a1475bf1$9386b17727e0f1c395464fe897af516c303b6cff4c5c3fb03a5cf749fe2cec8a',1,'active','2026-11-16 21:33:30','2026-11-16 21:33:30'),(3,'viewer','audit@secops.edu.vn','Lê Thị Thu Hà','viewer','pbkdf2_sha256$cc6020d2934951441521c91ed6a662f5$ad0acc33d7f4faba6095e5422a6d66e562b5fa461b10f5ea2e034cbf07d41726',1,'active','2026-11-16 21:33:30','2026-11-16 21:33:30'),(4,'khachhang_an','an.nguyen@cloudviet.vn','Nguyễn Văn An','customer','pbkdf2_sha256$652da38fd2c2632e33e5201c6fd4efe3$42fbe63eb1c097f94568fb9ac42fb8ce267e848ebe49ee2ffbc300e9f6b52958',1,'active','2026-12-01 14:54:59','2026-12-01 14:54:59'),(5,'vip_corp','cto@saoviet-finance.vn','Tập đoàn Tài chính Sao Việt (VIP)','customer','pbkdf2_sha256$ff1f099dc90891acfb929c94c5fc7ff6$a375c7ef24a722153ceb7b8d948e74397ddd37faff7ce2c226fc07b99c52c7c6',1,'active','2026-12-01 14:54:59','2026-12-01 14:54:59'),(9,'minhthu_corp','thu.pham@technova.vn','Phạm Minh Thư (TechNova)','customer','pbkdf2_sha256$122e63e92ea4f283d4dc3d05f1b19df1$25560caf3a1431001989a9b4a908f566f98e77c2af862e44fb9b752a8f7da5e6',1,'active','2026-12-03 21:52:01','2026-12-03 21:52:01'),(10,'hoangnam_it','nam.vo@saigonlog.vn','Võ Hoàng Nam (SaigonLog)','customer','pbkdf2_sha256$6f7b36ca10aff6053d5a1dda089a634d$390aaa98a4b30ce52f94a999ae1772ee73acd2eea50778eab49d7bc7bd050425',1,'active','2026-12-03 21:52:01','2026-12-03 21:52:01'),(11,'lananh_dev','lananh@vinapay.vn','Trần Lan Anh (VinaPay)','customer','pbkdf2_sha256$8313819cd8fde1a5ae5c6400f16ad5e1$6a45548d2e97351f1719eaddee77f99440add53ab7ba776b75a6ff1df05016b1',1,'active','2026-12-03 21:52:01','2026-12-03 21:52:01');
/*!40000 ALTER TABLE `users` ENABLE KEYS */;
UNLOCK TABLES;
DROP TABLE IF EXISTS `virtual_patch_rules`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `virtual_patch_rules` (
  `id` int NOT NULL AUTO_INCREMENT,
  `incident_id` int NOT NULL,
  `rule_description` text CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `applies_to` varchar(50) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `target` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `created_at` datetime NOT NULL DEFAULT (now()),
  `updated_at` datetime NOT NULL DEFAULT (now()),
  PRIMARY KEY (`id`),
  KEY `ix_virtual_patch_rules_applies_to` (`applies_to`),
  KEY `ix_virtual_patch_rules_created_at` (`created_at`),
  KEY `ix_virtual_patch_rules_id` (`id`),
  KEY `ix_virtual_patch_rules_target` (`target`),
  KEY `ix_virtual_patch_rules_incident_id` (`incident_id`),
  CONSTRAINT `virtual_patch_rules_ibfk_1` FOREIGN KEY (`incident_id`) REFERENCES `incidents` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=8 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

LOCK TABLES `virtual_patch_rules` WRITE;
/*!40000 ALTER TABLE `virtual_patch_rules` DISABLE KEYS */;
INSERT INTO `virtual_patch_rules` VALUES (3,3,'Vá ảo khóa /.git/config','WAF_VIRTUAL_PATCH','/.git/config','2026-11-21 00:48:22','2026-11-21 00:48:22'),(6,3,'Vá ảo chặn IDOR (#999)','WAF_VIRTUAL_PATCH','/api/v1/client/orders/999','2026-12-03 21:40:33','2026-12-03 21:40:33'),(7,3,'Vá ảo khóa /.env','WAF_VIRTUAL_PATCH','/.env','2026-12-03 21:57:54','2026-12-03 21:57:54');
/*!40000 ALTER TABLE `virtual_patch_rules` ENABLE KEYS */;
UNLOCK TABLES;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

