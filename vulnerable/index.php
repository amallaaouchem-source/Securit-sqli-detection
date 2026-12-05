<?php
declare(strict_types=1);

session_start();
require_once '/var/www/lab-common/app_helpers.php';

log_suspicious_inputs($_POST);

$loginMessage = '';
$pageError = '';
$products = [];
$search = request_string($_POST, 'search');
$executedSql = '';

try {
    $pdo = database_connection();

    if ($_SERVER['REQUEST_METHOD'] === 'POST' && request_string($_POST, 'action') === 'login') {
        $username = request_string($_POST, 'username');
        $password = request_string($_POST, 'password');

        // VULNÉRABLE : les champs sont concaténés directement dans la requête SQL.
        $sql = "SELECT id, username FROM users WHERE username = '$username' AND password_plain = '$password'";
        $executedSql = $sql;
        $statement = $pdo->query($sql);
        $user = $statement->fetch();

        if ($user !== false) {
            $_SESSION['username'] = $user['username'];
            $loginMessage = 'Connexion réussie pour ' . $user['username'] . '.';
        } else {
            $loginMessage = 'Identifiants invalides.';
        }
    }

    if ($_SERVER['REQUEST_METHOD'] === 'POST' && request_string($_POST, 'action') === 'search') {
        // VULNÉRABLE : le texte de recherche est inséré tel quel dans la requête.
        $sql = "SELECT name, description, price FROM products WHERE name LIKE '%$search%'";
        $executedSql = $sql;
        $products = $pdo->query($sql)->fetchAll();
    }
} catch (PDOException $error) {
    app_log('Erreur PDO (version vulnérable) : ' . $error->getMessage());
    $pageError = 'Erreur SQL : ' . $error->getMessage();
}
?>
<!doctype html>
<html lang="fr">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="stylesheet" href="style.css">
    <title>Laboratoire SQLi — version vulnérable</title>
</head>
<body>
    <header class="version-banner banner-vulnerable">
        <div class="page-shell banner-content">
            <span class="banner-label">Version vulnérable (démo)</span>
            <span class="banner-warning">Laboratoire local uniquement</span>
        </div>
    </header>
    <main class="page-shell">
        <div class="page-heading">
            <p class="eyebrow">Projet sécurité · ISET Radès</p>
            <h1>Détection et prévention des injections SQL</h1>
            <p class="page-intro">Compare les effets de saisies SQL sur les deux formulaires de démonstration.</p>
        </div>

        <div class="card-grid">
            <section class="card">
                <div class="card-heading">
                    <span class="card-icon" aria-hidden="true">01</span>
                    <div>
                        <h2>Connexion</h2>
                        <p>Vérifier les identifiants du compte de laboratoire.</p>
                    </div>
                </div>
                <form method="post" class="form-stack">
                    <input type="hidden" name="action" value="login">
                    <label class="form-field">Utilisateur
                        <input name="username" autocomplete="username" placeholder="Ex. demo">
                    </label>
                    <label class="form-field">Mot de passe
                        <input name="password" type="password" autocomplete="current-password" placeholder="Mot de passe de test">
                    </label>
                    <button class="button button-primary" type="submit">Se connecter</button>
                </form>
                <?php if ($loginMessage !== ''): ?>
                    <p class="notice <?= str_starts_with($loginMessage, 'Connexion réussie') ? 'notice-success' : 'notice-danger' ?>">
                        <?= html($loginMessage) ?>
                    </p>
                <?php endif; ?>
                <?php if (isset($_SESSION['username'])): ?>
                    <p class="session-label">Session active : <strong><?= html((string) $_SESSION['username']) ?></strong></p>
                <?php endif; ?>
            </section>

            <section class="card">
                <div class="card-heading">
                    <span class="card-icon" aria-hidden="true">02</span>
                    <div>
                        <h2>Recherche de produits</h2>
                        <p>Filtrer le catalogue de test par nom de produit.</p>
                    </div>
                </div>
                <form method="post" class="form-stack">
                    <input type="hidden" name="action" value="search">
                    <label class="form-field">Nom du produit
                        <input name="search" value="<?= html($search) ?>" placeholder="Ex. clavier">
                    </label>
                    <button class="button button-primary" type="submit">Rechercher</button>
                </form>
                <?php if ($_SERVER['REQUEST_METHOD'] === 'POST' && request_string($_POST, 'action') === 'search' && $pageError === ''): ?>
                    <p class="notice notice-info">
                        <?= $products === [] ? 'Aucun produit trouvé.' : count($products) . ' résultat(s) trouvé(s).' ?>
                    </p>
                <?php endif; ?>
            </section>
        </div>

        <?php if ($pageError !== ''): ?>
            <section class="card feedback-card">
                <p class="notice notice-warning"><?= html($pageError) ?></p>
            </section>
        <?php endif; ?>

        <?php if ($products !== []): ?>
            <section class="card results-card">
                <div class="section-heading">
                    <div>
                        <p class="eyebrow">Catalogue</p>
                        <h2>Résultats de recherche</h2>
                    </div>
                    <span class="result-count"><?= count($products) ?> résultat(s)</span>
                </div>
                <div class="table-wrap">
                    <table class="results-table">
                        <thead>
                            <tr><th scope="col">ID</th><th scope="col">Nom</th><th scope="col">Description</th><th scope="col">Prix</th></tr>
                        </thead>
                        <tbody>
                            <?php foreach ($products as $product): ?>
                                <tr class="product-row">
                                    <td><?= html((string) ($product['id'] ?? 'N/D')) ?></td>
                                    <td class="product-name"><?= html((string) $product['name']) ?></td>
                                    <td><?= html((string) $product['description']) ?></td>
                                    <td><?= html((string) $product['price']) ?> €</td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
                <p class="table-note">ID affiché « N/D » : la requête de recherche actuelle ne sélectionne pas cette colonne.</p>
            </section>
        <?php endif; ?>

        <?php if ($executedSql !== ''): ?>
            <details class="sql-preview" open>
                <summary>Requête SQL exécutée (aperçu pédagogique)</summary>
                <pre><code><?= html($executedSql) ?></code></pre>
            </details>
        <?php endif; ?>
        <footer class="page-footer">Démonstration pédagogique — ne pas exposer cette application sur un réseau public.</footer>
    </main>
</body>
</html>
