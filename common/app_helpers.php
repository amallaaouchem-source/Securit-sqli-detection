<?php
declare(strict_types=1);

const APP_LOG_PATH = '/var/log/app/app.log';

function request_string(array $source, string $key): string
{
    $value = $source[$key] ?? '';
    return is_string($value) ? $value : '';
}

function html(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function app_log(string $message): void
{
    $entry = sprintf("[%s] %s\n", date(DATE_ATOM), $message);
    if (file_put_contents(APP_LOG_PATH, $entry, FILE_APPEND | LOCK_EX) === false) {
        error_log('Impossible d’écrire dans le fichier de journalisation du laboratoire.');
    }
}

function log_suspicious_inputs(array $inputs): void
{
    $patterns = [
        '/\bUNION\b/i' => 'UNION',
        '/\bOR\s+[\'"]?1[\'"]?\s*=\s*[\'"]?1[\'"]?(?!\d)/i' => 'OR 1=1',
        '/--/' => '--',
        '/\bSLEEP\s*\(/i' => 'SLEEP',
    ];

    foreach ($inputs as $field => $value) {
        if (!is_string($value)) {
            continue;
        }

        foreach ($patterns as $pattern => $name) {
            if (preg_match($pattern, $value) === 1) {
                app_log(sprintf('[DETECTION] champ=%s motif=%s', (string) $field, $name));
            }
        }
    }
}

function database_connection(): PDO
{
    $host = getenv('DB_HOST') ?: 'db';
    $database = getenv('DB_NAME') ?: 'sqli_lab';
    $user = getenv('DB_USER') ?: '';
    $password = getenv('DB_PASSWORD') ?: '';
    $dsn = sprintf('mysql:host=%s;dbname=%s;charset=utf8mb4', $host, $database);

    return new PDO($dsn, $user, $password, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
}
