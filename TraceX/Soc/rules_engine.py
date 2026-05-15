class RulesEngine:

    def analyze(self, df):
        return self.detect(df)

    def detect(self, df):
        # On met tout en minuscule pour faciliter la comparaison
        url = df["url"].str.lower()

        # =========================
        # 🔴 SQL INJECTION
        # =========================
        df["soc_sqli"] = (
            url.str.contains(" or ", regex=False)
            | url.str.contains("1=1", regex=False)
            | url.str.contains("union select", regex=False)
            | url.str.contains("drop table", regex=False)
            | url.str.contains("insert into", regex=False)
            | url.str.contains("select ", regex=False)
            | url.str.contains("update ", regex=False)
            | url.str.contains("delete from", regex=False)
            | url.str.contains("sleep(", regex=False)        # ✅ Corrigé
            | url.str.contains("benchmark(", regex=False)    # ✅ Corrigé
            | url.str.contains("load data infile", regex=False)
            | url.str.contains("load_file(", regex=False)    # ✅ Ajouté pour ton test
        ).astype(int)

        # =========================
        # 🟠 XSS (Cross-Site Scripting)
        # =========================
        df["soc_xss"] = (
            url.str.contains("<script", regex=False)
            | url.str.contains("alert(", regex=False)
            | url.str.contains("onerror=", regex=False) 
            | url.str.contains("onload=", regex=False)
            | url.str.contains("javascript:", regex=False)
            | url.str.contains("document.cookie", regex=False)
            | url.str.contains("window.location", regex=False)
        ).astype(int)

        # =========================
        # 🟡 LFI (Local File Inclusion)
        # =========================
        df["soc_lfi"] = (
            url.str.contains("../", regex=False)
            | url.str.contains("/etc/passwd", regex=False)
            | url.str.contains("/etc/shadow", regex=False)
            | url.str.contains("/proc/self/", regex=False)
            | url.str.contains("/var/log/", regex=False)
            | url.str.contains("/windows/win.ini", regex=False)
        ).astype(int)

        # =========================
        # 🔵 RCE / CMD INJECTION
        # =========================
        df["soc_cmd"] = (
            url.str.contains(";", regex=False)
            | url.str.contains("&&", regex=False)
            | url.str.contains("cat ", regex=False)
            | url.str.contains("whoami", regex=False)    
            | url.str.contains("netstat", regex=False)
            | url.str.contains("ping ", regex=False)
        ).astype(int)

        return df