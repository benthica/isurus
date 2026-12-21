use crate::ast::{FieldDecl, Span, StructDecl, Type};

pub(crate) const KEYGEN: &str = "crypto_mlkem768_keygen";
pub(crate) const ENCAPS: &str = "crypto_mlkem768_encapsulate";
pub(crate) const DECAPS: &str = "crypto_mlkem768_decapsulate";
pub(crate) const KEY_PAIR: &str = "MlKem768KeyPair";
pub(crate) const ENCAPSULATION: &str = "MlKem768Encapsulation";
pub(crate) const PUBLIC_KEY: Type = Type::Bytes(1184);
pub(crate) const CIPHERTEXT: Type = Type::Bytes(1088);

pub(crate) fn private_key() -> Type {
    Type::Secret(Box::new(Type::Bytes(2400)))
}

pub(crate) fn shared_secret() -> Type {
    Type::Secret(Box::new(Type::Bytes(32)))
}

pub(crate) fn structs() -> [StructDecl; 2] {
    let span = Span { line: 0, col: 0 };
    let make_struct = |name: &str, fields: [(&str, Type); 2]| StructDecl {
        is_pub: true,
        is_linear: false,
        name: name.into(),
        fields: fields
            .into_iter()
            .map(|(name, ty)| FieldDecl {
                name: name.into(),
                ty,
                span,
            })
            .collect(),
        span,
    };
    [
        make_struct(
            KEY_PAIR,
            [("public_key", PUBLIC_KEY), ("private_key", private_key())],
        ),
        make_struct(
            ENCAPSULATION,
            [
                ("ciphertext", CIPHERTEXT),
                ("shared_secret", shared_secret()),
            ],
        ),
    ]
}

pub(crate) fn contains_secret(ty: &Type) -> bool {
    match ty {
        Type::Secret(_) => true,
        Type::Named(name) => matches!(name.as_str(), KEY_PAIR | ENCAPSULATION),
        Type::Res(ok, err) => contains_secret(ok) || contains_secret(err),
        Type::Opt(inner) => contains_secret(inner),
        _ => false,
    }
}
