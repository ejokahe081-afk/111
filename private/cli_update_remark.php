<?php
/**
 * CLI 脚本：更新设备备注（phone_name）
 * 用法：php cli_update_remark.php <phone_id> <new_name>
 * 输出：OK:<affected_rows> 或 ERR:<message>
 */

if (php_sapi_name() !== 'cli') {
    http_response_code(403);
    exit('Forbidden');
}

if ($argc < 3) {
    echo "ERR:Usage: php cli_update_remark.php <phone_id> <new_name>";
    exit(1);
}

$phoneId = $argv[1];
$newName = mb_substr($argv[2], 0, 50, 'utf-8');

require_once __DIR__ . '/app_config.php';

try {
    $pdo = new PDO(
        "mysql:host=" . DB_ServerName . ";dbname=" . DB_Name . ";charset=utf8mb4",
        DB_UserName,
        DB_Password
    );
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

    $stmt = $pdo->prepare("UPDATE phones SET phone_name = :name WHERE phone_id = :pid");
    $stmt->bindParam(':name', $newName, PDO::PARAM_STR);
    $stmt->bindParam(':pid', $phoneId, PDO::PARAM_STR);
    $stmt->execute();

    echo "OK:" . $stmt->rowCount();
} catch (PDOException $e) {
    echo "ERR:" . $e->getMessage();
    exit(1);
}
