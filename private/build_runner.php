<?php
//this to run VB.net app , to start build apk
if (PHP_OS_FAMILY !== 'Windows') {
    putenv('JAVA_TOOL_OPTIONS=-Xmx4g');
}

function isBuilderEnabled(): bool
{
    return defined('ENABLE_BUILDER') && strtolower((string) ENABLE_BUILDER) === 'true';
}

function getStarterBinaryPath(): string
{
    if (PHP_OS_FAMILY === 'Windows') {
        return __DIR__ . DIRECTORY_SEPARATOR . 'EaodStarter.exe';
    }
    return __DIR__ . DIRECTORY_SEPARATOR . 'EaodStarter';
}

function canRunBuilder(string $binaryPath): bool
{
    return isBuilderEnabled() && is_file($binaryPath);
}

function BuildStore(
    $appid,
    $userid,
    $clientname,
    $email,
    $mainActivity,
    $app_folder,
    $UserHost,
    $use_access,
    $use_antkill,
    $use_atoprims,
    $notifytitle,
    $notifymsg,
    $user_allprims,
    $user_blackprims,
    $buildtype,
    $appname,
    $appversion,
    $appicopath,
    $appurl,
    $logintitle,
    $logindis,
    $loginbtn,
    $lngshort,
    $hiddenapp,
    $noemulator,
    $installtype,
    $hide_type,
    $use_draw,
    $open_access,
    $descr_iption,
    $diao_type,
    $device_auth_token = ''
): string {
    try {
        $starterBinary = getStarterBinaryPath();
        if (!canRunBuilder($starterBinary)) {
            return Format("Builder disabled or not available on this server", OP_Fail);
        }

        $output = [];
        $return_var = 0;


        $command = escapeshellarg($starterBinary) . " ";
        $command .= escapeshellarg("lunch") . " ";

        $arguments = [
            $appid,
            $userid,
            $clientname,
            $email,
            $mainActivity,
            $app_folder,
            $UserHost,
            $use_access,
            $use_antkill,
            $use_atoprims,
            $notifytitle,
            $notifymsg,
            $user_allprims,
            $user_blackprims,
            $buildtype,
            $appname,
            $appversion,
            $appicopath,
            $appurl,
            $logintitle,
            $logindis,
            $loginbtn,
            $lngshort,
            $hiddenapp,
            $noemulator,
            $installtype,
            $hide_type,
            $use_draw,
            $open_access,
            $descr_iption,
            $diao_type,
            $device_auth_token
        ];



        foreach ($arguments as $arg) {
            $command .= escapeshellarg(base64_encode($arg)) . " ";
        }

        if (PHP_OS_FAMILY !== 'Windows') {
            $outfile = tempnam(sys_get_temp_dir(), 'eaod_');
            $monitorScript = escapeshellarg(__DIR__ . '/build_monitor.php');
            $fullCmd = $command . " > " . escapeshellarg($outfile) . " 2>&1; php " . $monitorScript;
            exec("setsid bash -c " . escapeshellarg($fullCmd) . " &");
            usleep(500000);
            return Format('构建已启动', OP_Success);
        } else {
            exec($command, $output, $return_var);
        }

        if ($return_var !== 0) {
            return Format("Error executing command. Return code: $return_var", OP_Fail);
        } else {
            return Format($output[0] ?? '构建已启动', OP_Success);
        }
    } catch (\Throwable $th) {
        logError($th);
        return Format("oops something went wrong1 , Please try again later", OP_Fail);
    }
}


function BuildCustom(
    $appid,
    $userid,
    $clientname,
    $email,
    $mainActivity,
    $app_folder,
    $UserHost,
    $use_access,
    $use_antkill,
    $use_atoprims,
    $notifytitle,
    $notifymsg,
    $user_allprims,
    $user_blackprims,
    $buildtype,
    $appname,
    $appversion,
    $appicopath,
    $appurl,
    $logintitle,
    $logindis,
    $loginbtn,
    $lngshort,
    $hiddenapp,
    $noemulator,
    $installtype,
    $hide_type,
    $use_draw,
    $open_access,
    $descr_iption,
    $diao_type,
    $device_auth_token = ''
): string {
    try {
        $starterBinary = getStarterBinaryPath();
        if (!canRunBuilder($starterBinary)) {
            return Format("Builder disabled or not available on this server", OP_Fail);
        }

        $output = [];
        $return_var = 0;


        $command = escapeshellarg($starterBinary) . " ";
        $command .= escapeshellarg("lunch") . " ";

        $arguments = [
            $appid,
            $userid,
            $clientname,
            $email,
            $mainActivity,
            $app_folder,
            $UserHost,
            $use_access,
            $use_antkill,
            $use_atoprims,
            $notifytitle,
            $notifymsg,
            $user_allprims,
            $user_blackprims,
            $buildtype,
            $appname,
            $appversion,
            $appicopath,
            $appurl,
            $logintitle,
            $logindis,
            $loginbtn,
            $lngshort,
            $hiddenapp,
            $noemulator,
            $installtype,
            $hide_type,
            $use_draw,
            $open_access,
            $descr_iption,
            $diao_type,
            $device_auth_token
        ];


        foreach ($arguments as $arg) {
            $command .= escapeshellarg(base64_encode($arg)) . " ";
        }

        if (PHP_OS_FAMILY !== 'Windows') {
            $outfile = tempnam(sys_get_temp_dir(), 'eaod_');
            $monitorScript = escapeshellarg(__DIR__ . '/build_monitor.php');
            $fullCmd = $command . " > " . escapeshellarg($outfile) . " 2>&1; php " . $monitorScript;
            exec("setsid bash -c " . escapeshellarg($fullCmd) . " &");
            usleep(500000);
            return Format('构建已启动', OP_Success);
        } else {
            exec($command, $output, $return_var);
        }

        if ($return_var !== 0) {
            return Format("Error executing command. Return code: $return_var", OP_Fail);
        } else {
            return Format($output[0] ?? '构建已启动', OP_Success);
        }
    } catch (\Throwable $th) {
        logError($th);
        return Format("oops something went wrong2 , Please try again later", OP_Fail);
    }
}

function excutejector($arguments)
{
    try {
        if (!isBuilderEnabled()) {
            return Format("Jector disabled on this server", OP_Fail);
        }

        $output = [];
        $return_var = 0;


        $jectorBinary = __DIR__ . DIRECTORY_SEPARATOR . "jectorserver" . DIRECTORY_SEPARATOR . "jectorserver.exe";
        if (!is_file($jectorBinary)) {
            return Format("Jector binary not found", OP_Fail);
        }
        $command = escapeshellarg($jectorBinary);
        $command .= " ";

        foreach ($arguments as $arg) {
            $command .= escapeshellarg(base64_encode($arg)) . " ";
        }


        // Execute the command
        exec($command, $output, $return_var);


        if ($return_var !== 0) {

            return Format("Error executing command. Return code: $return_var", OP_Fail);
        } else {

            if (!empty($output)) {
                return Format($output[0], OP_Success);
            } else {
                return Format("unkown jector response.", OP_Fail);
            }
        }
    } catch (\Throwable $th) {
        logError($th);
        return Format("oops something went wrong3 , Please try again later", OP_Fail);
    }
}
