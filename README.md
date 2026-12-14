import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox

BASE = "tickets.db"
FICHIER_JSON = "tickets.json"  # ancien fichier, importé une seule fois
PRIORITES = ("Basse", "Normale", "Haute", "Urgente")
STATUTS = ("ouvert", "en cours", "fermé")
NON_ASSIGNE = "Non assigné"
LONGUEUR_MIN_MDP = 4


class BaseDeDonnees:
    """Gère la base SQLite : comptes utilisateurs et tickets, reliés entre eux."""

    def __init__(self, chemin=BASE):
        nouvelle = not os.path.exists(chemin)
        self.conn = sqlite3.connect(chemin)
        self.conn.execute("PRAGMA foreign_keys = ON")  # active les liens entre tables
        self._creer_tables()
        if nouvelle:
            self._importer_json()

    def _creer_tables(self):
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS utilisateurs (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                nom          TEXT NOT NULL UNIQUE,
                mot_de_passe TEXT,
                sel          TEXT,
                role         TEXT DEFAULT 'utilisateur'
            );
            CREATE TABLE IF NOT EXISTS tickets (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                date        TEXT,
                titre       TEXT NOT NULL,
                description TEXT,
                priorite    TEXT DEFAULT 'Normale',
                statut      TEXT DEFAULT 'ouvert',
                assigne_id  INTEGER REFERENCES utilisateurs(id) ON DELETE SET NULL
            );
        """)
        # Mise à jour d'une ancienne base (sans colonnes de connexion)
        colonnes = [c[1] for c in self.conn.execute("PRAGMA table_info(utilisateurs)")]
        for nom_col, definition in (("mot_de_passe", "TEXT"), ("sel", "TEXT"),
                                    ("role", "TEXT DEFAULT 'utilisateur'")):
            if nom_col not in colonnes:
                self.conn.execute(f"ALTER TABLE utilisateurs ADD COLUMN {nom_col} {definition}")
        self.conn.commit()

    def _importer_json(self):
        """Reprend les tickets de l'ancien tickets.json à la création de la base."""
        if not os.path.exists(FICHIER_JSON):
            return
        with open(FICHIER_JSON, "r", encoding="utf-8") as f:
            anciens = json.load(f)
        for t in anciens:
            nom = (t.get("assigne") or "").strip()
            uid = self.ajouter_utilisateur(nom) if nom else None
            self.conn.execute(
                "INSERT INTO tickets (id, date, titre, description, priorite, statut, assigne_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (t["id"], t.get("date", "-"), t["titre"], t.get("description", ""),
                 t.get("priorite", "Normale"), t.get("statut", "ouvert"), uid))
        self.conn.commit()

    # --- Comptes et connexion ---
    @staticmethod
    def _hasher(mot_de_passe, sel):
        """Le mot de passe n'est jamais stocké en clair : on garde son empreinte."""
        return hashlib.pbkdf2_hmac("sha256", mot_de_passe.encode("utf-8"), sel, 200_000)

    def aucun_compte(self):
        n = self.conn.execute(
            "SELECT COUNT(*) FROM utilisateurs WHERE mot_de_passe IS NOT NULL").fetchone()[0]
        return n == 0

    def definir_mot_de_passe(self, nom, mot_de_passe, role=None):
        """Crée le compte s'il n'existe pas, sinon change son mot de passe."""
        self.ajouter_utilisateur(nom)
        sel = os.urandom(16)
        hache = self._hasher(mot_de_passe, sel).hex()
        if role:
            self.conn.execute(
                "UPDATE utilisateurs SET mot_de_passe = ?, sel = ?, role = ? WHERE nom = ?",
                (hache, sel.hex(), role, nom))
        else:
            self.conn.execute(
                "UPDATE utilisateurs SET mot_de_passe = ?, sel = ? WHERE nom = ?",
                (hache, sel.hex(), nom))
        self.conn.commit()

    def verifier_connexion(self, nom, mot_de_passe):
        """Renvoie (id, nom, role) si identifiant et mot de passe sont bons, sinon None."""
        ligne = self.conn.execute(
            "SELECT id, nom, mot_de_passe, sel, role FROM utilisateurs "
            "WHERE nom = ? COLLATE NOCASE", (nom,)).fetchone()
        if not ligne or not ligne[2]:
            return None
        hache = self._hasher(mot_de_passe, bytes.fromhex(ligne[3])).hex()
        if hmac.compare_digest(hache, ligne[2]):
            return (ligne[0], ligne[1], ligne[4])
        return None

    def liste_comptes(self):
        return self.conn.execute(
            "SELECT id, nom, role, mot_de_passe IS NOT NULL FROM utilisateurs ORDER BY nom"
        ).fetchall()

    # --- Utilisateurs ---
    def ajouter_utilisateur(self, nom):
        self.conn.execute("INSERT OR IGNORE INTO utilisateurs (nom) VALUES (?)", (nom,))
        self.conn.commit()
        return self.conn.execute("SELECT id FROM utilisateurs WHERE nom = ?", (nom,)).fetchone()[0]

    def liste_utilisateurs(self):
        return self.conn.execute("SELECT id, nom FROM utilisateurs ORDER BY nom").fetchall()

    def supprimer_utilisateur(self, uid):
        # ON DELETE SET NULL : ses tickets deviennent "Non assigné"
        self.conn.execute("DELETE FROM utilisateurs WHERE id = ?", (uid,))
        self.conn.commit()

    # --- Tickets ---
    def ajouter_ticket(self, titre, description, priorite, assigne_id):
        date = datetime.now().strftime("%Y-%m-%d %H:%M")
        self.conn.execute(
            "INSERT INTO tickets (date, titre, description, priorite, statut, assigne_id) "
            "VALUES (?, ?, ?, ?, 'ouvert', ?)",
            (date, titre, description, priorite, assigne_id))
        self.conn.commit()

    def liste_tickets(self, statut=None):
        requete = ("SELECT t.id, t.date, t.titre, t.priorite, COALESCE(u.nom, ?), "
                   "t.statut, t.description "
                   "FROM tickets t LEFT JOIN utilisateurs u ON u.id = t.assigne_id")
        params = [NON_ASSIGNE]
        if statut:
            requete += " WHERE t.statut = ?"
            params.append(statut)
        requete += " ORDER BY t.id"
        return self.conn.execute(requete, params).fetchall()

    def changer_statut(self, numero, statut):
        self.conn.execute("UPDATE tickets SET statut = ? WHERE id = ?", (statut, numero))
        self.conn.commit()

    def assigner(self, numero, uid):
        self.conn.execute("UPDATE tickets SET assigne_id = ? WHERE id = ?", (uid, numero))
        self.conn.commit()

    def supprimer_ticket(self, numero):
        self.conn.execute("DELETE FROM tickets WHERE id = ?", (numero,))
        self.conn.commit()

    def fermer(self):
        self.conn.close()


class FenetreLogin(tk.Tk):
    """Fenêtre de connexion affichée au lancement."""

    def __init__(self, db):
        super().__init__()
        self.db = db
        self.utilisateur = None  # (id, nom, role) une fois connecté
        self.creation = db.aucun_compte()  # premier lancement : on crée l'administrateur
        self.title("Connexion")
        self.resizable(False, False)

        titre = "Créer le compte administrateur" if self.creation else "Connexion"
        ttk.Label(self, text=titre, font=("Segoe UI", 14, "bold")).pack(padx=40, pady=(20, 8))
        if self.creation:
            ttk.Label(self, text="Premier lancement : ce compte pourra créer les autres.",
                      wraplength=280).pack(padx=30)

        ttk.Label(self, text="Identifiant :").pack(anchor="w", padx=30, pady=(12, 2))
        self.entree_nom = ttk.Entry(self, width=30)
        self.entree_nom.pack(padx=30)

        ttk.Label(self, text="Mot de passe :").pack(anchor="w", padx=30, pady=(10, 2))
        self.entree_mdp = ttk.Entry(self, width=30, show="*")
        self.entree_mdp.pack(padx=30)

        if self.creation:
            ttk.Label(self, text="Confirmer le mot de passe :").pack(anchor="w", padx=30, pady=(10, 2))
            self.entree_confirm = ttk.Entry(self, width=30, show="*")
            self.entree_confirm.pack(padx=30)

        texte_bouton = "Créer le compte" if self.creation else "Se connecter"
        ttk.Button(self, text=texte_bouton, command=self.valider).pack(pady=20, ipady=4)

        self.bind("<Return>", lambda e: self.valider())
        self.entree_nom.focus_set()

    def valider(self):
        nom = self.entree_nom.get().strip()
        mdp = self.entree_mdp.get()
        if not nom or not mdp:
            messagebox.showwarning("Attention", "Remplis l'identifiant et le mot de passe.")
            return
        if self.creation:
            if len(mdp) < LONGUEUR_MIN_MDP:
                messagebox.showwarning(
                    "Attention", f"Le mot de passe doit faire au moins {LONGUEUR_MIN_MDP} caractères.")
                return
            if mdp != self.entree_confirm.get():
                messagebox.showwarning("Attention", "Les deux mots de passe sont différents.")
                return
            self.db.definir_mot_de_passe(nom, mdp, role="admin")
        utilisateur = self.db.verifier_connexion(nom, mdp)
        if utilisateur:
            self.utilisateur = utilisateur
            self.destroy()
        else:
            messagebox.showerror("Erreur", "Identifiant ou mot de passe incorrect.")
            self.entree_mdp.delete(0, "end")


class Application(tk.Tk):
    def __init__(self, db, utilisateur):
        super().__init__()
        self.db = db
        self.utilisateur = utilisateur  # (id, nom, role)
        self.deconnexion = False
        self.personnes = {}  # nom -> id
        self.title(f"Gestion de tickets — connecté : {utilisateur[1]}")
        self.geometry("920x560")

        # --- Formulaire de création ---
        cadre = ttk.LabelFrame(self, text="Nouveau ticket")
        cadre.pack(fill="x", padx=10, pady=8)

        ttk.Label(cadre, text="Titre :").grid(row=0, column=0, padx=5, pady=5, sticky="e")
        self.entree_titre = ttk.Entry(cadre, width=45)
        self.entree_titre.grid(row=0, column=1, padx=5, pady=5, sticky="w")

        ttk.Label(cadre, text="Priorité :").grid(row=0, column=2, padx=5, pady=5, sticky="e")
        self.combo_priorite = ttk.Combobox(cadre, values=PRIORITES, state="readonly", width=15)
        self.combo_priorite.set("Normale")
        self.combo_priorite.grid(row=0, column=3, padx=5, pady=5, sticky="w")

        ttk.Label(cadre, text="Description :").grid(row=1, column=0, padx=5, pady=5, sticky="e")
        self.entree_desc = ttk.Entry(cadre, width=45)
        self.entree_desc.grid(row=1, column=1, padx=5, pady=5, sticky="w")

        ttk.Label(cadre, text="Assigné à :").grid(row=1, column=2, padx=5, pady=5, sticky="e")
        self.combo_assigne = ttk.Combobox(cadre, state="readonly", width=15)
        self.combo_assigne.grid(row=1, column=3, padx=5, pady=5, sticky="w")

        ttk.Button(cadre, text="Ajouter", command=self.ajouter).grid(
            row=0, column=4, rowspan=2, padx=12, ipady=8
        )

        # --- Barre du haut : filtre, compte connecté ---
        barre_filtre = ttk.Frame(self)
        barre_filtre.pack(fill="x", padx=10, pady=(0, 5))
        ttk.Label(barre_filtre, text="Filtrer par statut :").pack(side="left", padx=(0, 5))
        self.filtre_statut = ttk.Combobox(
            barre_filtre, values=("Tous",) + STATUTS, state="readonly", width=15
        )
        self.filtre_statut.set("Tous")
        self.filtre_statut.pack(side="left")
        self.filtre_statut.bind("<<ComboboxSelected>>", lambda e: self.rafraichir())

        ttk.Button(barre_filtre, text="Déconnexion", command=self.se_deconnecter).pack(side="right")
        if utilisateur[2] == "admin":
            ttk.Button(barre_filtre, text="Gérer les comptes",
                       command=self.ouvrir_comptes).pack(side="right", padx=5)
        role = "administrateur" if utilisateur[2] == "admin" else "utilisateur"
        ttk.Label(barre_filtre, text=f"Connecté : {utilisateur[1]} ({role})").pack(side="right", padx=15)

        # --- Tableau des tickets ---
        colonnes = ("id", "date", "titre", "priorite", "assigne", "statut", "description")
        self.tableau = ttk.Treeview(self, columns=colonnes, show="headings", height=12)
        entetes = ("ID", "Date", "Titre", "Priorité", "Assigné à", "Statut", "Description")
        largeurs = (45, 110, 170, 80, 110, 80, 290)
        for col, titre_col, largeur in zip(colonnes, entetes, largeurs):
            self.tableau.heading(col, text=titre_col)
            self.tableau.column(col, width=largeur)
        self.tableau.pack(fill="both", expand=True, padx=10)

        # --- Boutons d'action ---
        boutons = ttk.Frame(self)
        boutons.pack(pady=(10, 4))
        ttk.Button(boutons, text="Prendre en charge (En cours)", command=self.prendre_en_charge).pack(side="left", padx=5)
        ttk.Button(boutons, text="Fermer le ticket", command=self.fermer).pack(side="left", padx=5)
        ttk.Button(boutons, text="Supprimer le ticket", command=self.supprimer).pack(side="left", padx=5)

        reassigner = ttk.Frame(self)
        reassigner.pack(pady=(0, 10))
        ttk.Label(reassigner, text="Assigner le ticket sélectionné à :").pack(side="left", padx=5)
        self.combo_reassigne = ttk.Combobox(reassigner, state="readonly", width=18)
        self.combo_reassigne.pack(side="left", padx=5)
        ttk.Button(reassigner, text="Assigner", command=self.reassigner).pack(side="left", padx=5)

        self.maj_personnes()
        self.rafraichir()

    def se_deconnecter(self):
        self.deconnexion = True
        self.destroy()

    # ---------- Comptes ----------
    def maj_personnes(self):
        """Recharge la liste des personnes dans les deux listes déroulantes."""
        self.personnes = {nom: uid for uid, nom in self.db.liste_utilisateurs()}
        valeurs = (NON_ASSIGNE,) + tuple(self.personnes)
        for combo in (self.combo_assigne, self.combo_reassigne):
            actuel = combo.get()
            combo["values"] = valeurs
            combo.set(actuel if actuel in valeurs else NON_ASSIGNE)

    def ouvrir_comptes(self):
        """Fenêtre réservée à l'administrateur : créer des comptes, changer un mot de passe."""
        fen = tk.Toplevel(self)
        fen.title("Comptes")
        fen.geometry("340x440")
        fen.transient(self)

        ttk.Label(fen, text="Identifiant :").pack(anchor="w", padx=10, pady=(10, 2))
        entree_nom = ttk.Entry(fen)
        entree_nom.pack(fill="x", padx=10)
        ttk.Label(fen, text="Mot de passe :").pack(anchor="w", padx=10, pady=(8, 2))
        entree_mdp = ttk.Entry(fen, show="*")
        entree_mdp.pack(fill="x", padx=10)
        barre = ttk.Frame(fen)
        barre.pack(pady=10)
        liste = tk.Listbox(fen)
        liste.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        comptes = []

        def remplir():
            comptes.clear()
            comptes.extend(self.db.liste_comptes())
            liste.delete(0, "end")
            for _, nom, role, a_mdp in comptes:
                texte = nom + (" (admin)" if role == "admin" else "")
                if not a_mdp:
                    texte += " — pas de mot de passe"
                liste.insert("end", texte)

        def choisir(_event=None):
            sel = liste.curselection()
            if sel:
                entree_nom.delete(0, "end")
                entree_nom.insert(0, comptes[sel[0]][1])

        def enregistrer():
            nom = entree_nom.get().strip()
            mdp = entree_mdp.get()
            if not nom or len(mdp) < LONGUEUR_MIN_MDP:
                messagebox.showwarning(
                    "Attention",
                    f"Indique un identifiant et un mot de passe d'au moins {LONGUEUR_MIN_MDP} caractères.",
                    parent=fen)
                return
            self.db.definir_mot_de_passe(nom, mdp)
            entree_nom.delete(0, "end")
            entree_mdp.delete(0, "end")
            remplir()
            self.maj_personnes()

        def supprimer():
            sel = liste.curselection()
            if not sel:
                messagebox.showwarning("Attention", "Sélectionne un compte.", parent=fen)
                return
            uid, nom = comptes[sel[0]][0], comptes[sel[0]][1]
            if uid == self.utilisateur[0]:
                messagebox.showwarning("Attention", "Tu ne peux pas supprimer ton propre compte.", parent=fen)
                return
            if messagebox.askyesno(
                "Confirmation",
                f"Supprimer {nom} ? Ses tickets deviendront « {NON_ASSIGNE} ».",
                parent=fen,
            ):
                self.db.supprimer_utilisateur(uid)
                remplir()
                self.maj_personnes()
                self.rafraichir()

        liste.bind("<<ListboxSelect>>", choisir)
        entree_mdp.bind("<Return>", lambda e: enregistrer())
        ttk.Button(barre, text="Créer / changer le mot de passe", command=enregistrer).pack(side="left", padx=5)
        ttk.Button(barre, text="Supprimer", command=supprimer).pack(side="left", padx=5)
        remplir()
        entree_nom.focus_set()

    # ---------- Tickets ----------
    def rafraichir(self):
        self.tableau.delete(*self.tableau.get_children())
        filtre = self.filtre_statut.get()
        statut = None if filtre == "Tous" else filtre
        for ligne in self.db.liste_tickets(statut):
            self.tableau.insert("", "end", iid=str(ligne[0]), values=ligne)

    def ticket_selectionne(self):
        selection = self.tableau.selection()
        if not selection:
            messagebox.showwarning("Attention", "Sélectionne d'abord un ticket.")
            return None
        return int(selection[0])

    def ajouter(self):
        titre = self.entree_titre.get().strip()
        if not titre:
            messagebox.showwarning("Attention", "Le titre est obligatoire.")
            return
        self.db.ajouter_ticket(
            titre,
            self.entree_desc.get().strip(),
            self.combo_priorite.get(),
            self.personnes.get(self.combo_assigne.get()),  # None si « Non assigné »
        )
        self.entree_titre.delete(0, "end")
        self.entree_desc.delete(0, "end")
        self.combo_assigne.set(NON_ASSIGNE)
        self.combo_priorite.set("Normale")
        self.rafraichir()

    def prendre_en_charge(self):
        numero = self.ticket_selectionne()
        if numero:
            self.db.changer_statut(numero, "en cours")
            self.rafraichir()

    def fermer(self):
        numero = self.ticket_selectionne()
        if numero:
            self.db.changer_statut(numero, "fermé")
            self.rafraichir()

    def reassigner(self):
        numero = self.ticket_selectionne()
        if numero:
            self.db.assigner(numero, self.personnes.get(self.combo_reassigne.get()))
            self.rafraichir()

    def supprimer(self):
        numero = self.ticket_selectionne()
        if numero and messagebox.askyesno("Confirmation", f"Supprimer le ticket #{numero} ?"):
            self.db.supprimer_ticket(numero)
            self.rafraichir()


def main():
    db = BaseDeDonnees()
    while True:
        login = FenetreLogin(db)
        login.mainloop()
        if not login.utilisateur:  # fenêtre de connexion fermée : on quitte
            break
        app = Application(db, login.utilisateur)
        app.mainloop()
        if not app.deconnexion:  # fenêtre fermée avec la croix : on quitte
            break
    db.fermer()


if __name__ == "__main__":
    main()
