//! Independent test keypairs from mihomo 3c0d10a5 `generate ech-keypair public.ech.test`.
//! The second and third captures change the config ID in both encodings.

pub const FIRST: (&str, &str) = (
    "AEr+DQBGAAAgACAtmmy/sWjTVwmVucE/ZSYz902xvx9ISzzlteWhwKiIZAAMAAEAAQABAAIAAQADAA9wdWJsaWMuZWNoLnRlc3QAAA==",
    concat!(
        "-----BEGIN ECH KEYS-----\n",
        "ACBtQAJot3ie8tsafnIygITMQspY3FBxQ5E5pAUjHHeBPgBK/g0ARgAAIAAgLZps\n",
        "v7Fo01cJlbnBP2UmM/dNsb8fSEs85bXlocCoiGQADAABAAEAAQACAAEAAwAPcHVi\n",
        "bGljLmVjaC50ZXN0AAA=\n",
        "-----END ECH KEYS-----\n",
    ),
);

pub const SECOND: (&str, &str) = (
    "AEr+DQBGAQAgACBsqZqj2s9RQ+lB+z4/XuStQaeIQsP0yOJCgGHo+gCPbAAMAAEAAQABAAIAAQADAA9wdWJsaWMuZWNoLnRlc3QAAA==",
    concat!(
        "-----BEGIN ECH KEYS-----\n",
        "ACA6y32sNet7OqSbE5VWzQFU6s0i4Zipo4dFSbprJLqqHABK/g0ARgEAIAAgbKma\n",
        "o9rPUUPpQfs+P17krUGniELD9MjiQoBh6PoAj2wADAABAAEAAQACAAEAAwAPcHVi\n",
        "bGljLmVjaC50ZXN0AAA=\n",
        "-----END ECH KEYS-----\n",
    ),
);

pub const THIRD: (&str, &str) = (
    "AEr+DQBGAgAgACD7+gdRCxos3l5uFWyULratFAWaaOy/58NfGAetjczLFwAMAAEAAQABAAIAAQADAA9wdWJsaWMuZWNoLnRlc3QAAA==",
    concat!(
        "-----BEGIN ECH KEYS-----\n",
        "ACDaZIL66q+CokpKp2s1IMcTAp3C+3N7vaVRoxSuSoR4ywBK/g0ARgIAIAAg+/oH\n",
        "UQsaLN5ebhVslC62rRQFmmjsv+fDXxgHrY3MyxcADAABAAEAAQACAAEAAwAPcHVi\n",
        "bGljLmVjaC50ZXN0AAA=\n",
        "-----END ECH KEYS-----\n",
    ),
);
