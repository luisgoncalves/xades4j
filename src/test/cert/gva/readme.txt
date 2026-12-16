======== Description ========

Certificate and CRL from ACCV RAIZ 1.

The CRL may need to be updated (see CRL distribution point in the certificate):

    openssl x509 -noout -text -in src/test/cert/gva/accvroot1.cer -inform DER

The default TSA is from http://www.accv.es/ and its certificate is issued by the above CA.

======== Trust-anchors keystore =========

keytool -importcert -alias accvCA -file "accvroot1.cer" -keystore trustAnchor -storepass password