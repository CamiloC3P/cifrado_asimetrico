# 1. Importacion de librerias necesarias

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
import PyPDF2

# 2. Generación de claves RSA

# Clave privada
llave_privada = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
    backend=default_backend()
)

# Clave publica
llave_publica = llave_privada.public_key()

# 3. Crear y firmar un mensaje

# Mensaje
mensaje = b"Este es un mensaje oficial firmado digitalmente."

# Firma digital
firma = llave_privada.sign(
    mensaje,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH
    ),
    hashes.SHA256()
)

# Guardado de la firma en archivo .sig
with open("firma_digital.sig", "wb") as f:
    f.write(firma)

# 4. Cifrado archivo PDF

# Leer contenido del PDF
lector = PyPDF2.PdfReader("PDF-Prueba.pdf")
contenido_pdf = ""
for page in lector.pages:
    contenido_pdf += page.extract_text()

# Cifrado del contenido del PDF con la clave publica
contenido_cifrado = llave_publica.encrypt(
    contenido_pdf.encode('utf-8'),
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

# Guardado de contenido cifrado
with open("contenido_cifrado_pdf.bin", "wb") as f:
    f.write(contenido_cifrado)

# 5. Desencriptar archivo PDF y verificar la firma

# Leer contenido cifrado
with open("contenido_cifrado_pdf.bin", "rb") as f:
    cifrado_leido = f.read()

# Desencriptar
try:
    descifrado = llave_privada.decrypt(
        cifrado_leido,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    print("✅ Contenido descifrado exitosamente:")
    print(descifrado.decode())

# Verificar firma
    llave_publica.verify(
        firma,
        mensaje,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    print("✅ Firma verificada correctamente. El contenido es confiable.")
except Exception as e:
    print("❌ Error al descifrar o verificar firma:", e)