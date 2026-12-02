# VaniaLock sur Netlify

VaniaLock comprend une console d’administration pour créer, révoquer et réinitialiser des licences, ainsi qu’une API de vérification signée. Le déploiement Netlify utilise Netlify Server, Netlify Database (Postgres) et Netlify Identity. Il ne lance pas l’ancien service Python.

## Premier accès

`VANIALOCK_ADMIN_EMAIL` autorise une seule adresse à gérer les licences. La variable est lue côté serveur dans la portée Functions. Le mot de passe est géré par Netlify Identity : `VANIALOCK_ADMIN_PASSWORD` et `VANIALOCK_FLASK_SECRET` ne sont pas utilisés par ce déploiement.

Après déploiement, ouvre la page d’accueil et sélectionne **Premier accès**. Utilise l’adresse autorisée, choisis un nouveau mot de passe unique, puis ouvre le lien de confirmation reçu par e-mail. Si ce compte Identity existe déjà, utilise **Se connecter** ou **Mot de passe oublié**. La confirmation par e-mail doit rester activée pour les inscriptions ouvertes ; en mode sur invitation, le lien d’invitation mène au formulaire de choix du mot de passe.

## API de licences

- `GET /api/public-key` donne la clé publique Ed25519 brute encodée en Base64.
- `POST /api/verify` attend un objet JSON contenant `key`, `hwid` et `nonce`. Une réponse signée contient `ok`, `code`, `nonce` et `signature`. La signature Base64 porte sur l’objet compact sans `signature`, clés triées et caractères non ASCII échappés, comme dans la version Python.

Le premier appel à l’API initialise automatiquement la clé de signature si nécessaire. La base conserve cette clé pour les redéploiements et n’envoie que la partie publique aux clients. En dehors de la production, l’API utilise une clé de signature distincte.

L’installation Netlify part d’une base neuve. Elle n’importe pas de licences SQLite ni de clé de signature d’un VPS. Un client qui épingle la clé publique doit recevoir celle de l’installation Netlify avant de vérifier ses réponses. Le fichier `installation.txt` concerne uniquement l’installation historique sur VPS.
