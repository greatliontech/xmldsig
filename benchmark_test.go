package xmldsig

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

func benchCertAndKey(b *testing.B) (*x509.CertPool, *x509.Certificate, *rsa.PrivateKey) {
	b.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		b.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Bench Root CA"},
		NotBefore:             time.Unix(tEarly-7200, 0),
		NotAfter:              time.Unix(tLate+86400, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		b.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		b.Fatal(err)
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		b.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "Bench Signer"},
		NotBefore:    time.Unix(tEarly-3600, 0),
		NotAfter:     time.Unix(tLate, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		b.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		b.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool, leaf, leafKey
}

func benchFacturaeXML(lines int) []byte {
	var sb strings.Builder
	sb.Grow(lines * 360)
	sb.WriteString(`<fe:Facturae xmlns:fe="http://www.facturae.es/Facturae/2014/v3.2.2/Facturae">`)
	sb.WriteString(`<FileHeader><SchemaVersion>3.2.2</SchemaVersion><Modality>I</Modality><InvoiceIssuerType>EM</InvoiceIssuerType></FileHeader>`)
	sb.WriteString(`<Parties><SellerParty><TaxIdentification><PersonTypeCode>J</PersonTypeCode><ResidenceTypeCode>R</ResidenceTypeCode><TaxIdentificationNumber>B12345678</TaxIdentificationNumber></TaxIdentification></SellerParty>`)
	sb.WriteString(`<BuyerParty><TaxIdentification><PersonTypeCode>J</PersonTypeCode><ResidenceTypeCode>R</ResidenceTypeCode><TaxIdentificationNumber>A87654321</TaxIdentificationNumber></TaxIdentification></BuyerParty></Parties>`)
	sb.WriteString(`<Invoices><Invoice><InvoiceHeader><InvoiceNumber>2026-0001</InvoiceNumber><InvoiceDocumentType>FC</InvoiceDocumentType><InvoiceClass>OO</InvoiceClass></InvoiceHeader>`)
	sb.WriteString(`<Items>`)
	for i := 1; i <= lines; i++ {
		fmt.Fprintf(&sb, `<InvoiceLine><ItemDescription>Consulting &amp; Software Line %d</ItemDescription><Quantity>1.00</Quantity><UnitOfMeasure>01</UnitOfMeasure><UnitPriceWithoutTax>100.000000</UnitPriceWithoutTax><TotalCost>100.000000</TotalCost><GrossAmount>100.000000</GrossAmount></InvoiceLine>`, i)
	}
	sb.WriteString(`</Items><InvoiceTotals><TotalGrossAmount>2500.00</TotalGrossAmount><InvoiceTotal>3025.00</InvoiceTotal></InvoiceTotals></Invoice></Invoices></fe:Facturae>`)
	return []byte(sb.String())
}

func benchUBL200KBXML() []byte {
	var sb strings.Builder
	sb.Grow(220 * 1024)
	sb.WriteString(`<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2" xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2" xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">`)
	sb.WriteString(`<cbc:CustomizationID>urn:cen.eu:en16931:2017</cbc:CustomizationID><cbc:ID>INV-2026-9001</cbc:ID><cbc:IssueDate>2026-03-01</cbc:IssueDate><cbc:InvoiceTypeCode>380</cbc:InvoiceTypeCode><cbc:DocumentCurrencyCode>EUR</cbc:DocumentCurrencyCode>`)
	sb.WriteString(`<cac:AccountingSupplierParty><cac:Party><cac:PartyTaxScheme><cbc:CompanyID>ESB12345678</cbc:CompanyID></cac:PartyTaxScheme></cac:Party></cac:AccountingSupplierParty>`)
	sb.WriteString(`<cac:AccountingCustomerParty><cac:Party><cac:PartyTaxScheme><cbc:CompanyID>ESA87654321</cbc:CompanyID></cac:PartyTaxScheme></cac:Party></cac:AccountingCustomerParty>`)
	for i := 1; sb.Len() < 200*1024; i++ {
		fmt.Fprintf(&sb, `<cac:InvoiceLine><cbc:ID>%d</cbc:ID><cbc:InvoicedQuantity unitCode="EA">1</cbc:InvoicedQuantity><cbc:LineExtensionAmount currencyID="EUR">42.50</cbc:LineExtensionAmount><cac:Item><cbc:Name>Enterprise Subscription Unit #%04d</cbc:Name><cbc:Description>Standard EN 16931 line description for item %04d</cbc:Description></cac:Item><cac:Price><cbc:PriceAmount currencyID="EUR">42.50</cbc:PriceAmount></cac:Price></cac:InvoiceLine>`, i, i, i)
	}
	sb.WriteString(`<cac:LegalMonetaryTotal><cbc:PayableAmount currencyID="EUR">21250.00</cbc:PayableAmount></cac:LegalMonetaryTotal></Invoice>`)
	return []byte(sb.String())
}

func BenchmarkParse(b *testing.B) {
	raw := benchFacturaeXML(25)
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		doc, err := Parse(raw)
		if err != nil {
			b.Fatal(err)
		}
		_ = doc
	}
}

func BenchmarkCanonicalize_C14N10(b *testing.B) {
	raw := benchFacturaeXML(25)
	doc, err := Parse(raw)
	if err != nil {
		b.Fatal(err)
	}
	c, err := NewCanonicalizer(AlgC14N10)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		out, err := c.Canonicalize(doc.Root())
		if err != nil {
			b.Fatal(err)
		}
		_ = out
	}
}

func BenchmarkCanonicalize_ExcC14N(b *testing.B) {
	raw := benchFacturaeXML(25)
	doc, err := Parse(raw)
	if err != nil {
		b.Fatal(err)
	}
	c, err := NewCanonicalizer(AlgExcC14N)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		out, err := c.Canonicalize(doc.Root())
		if err != nil {
			b.Fatal(err)
		}
		_ = out
	}
}

func BenchmarkSignEnveloped_Facturae(b *testing.B) {
	_, leaf, leafKey := benchCertAndKey(b)
	raw := benchFacturaeXML(25)
	signer := facturaeShapedSigner(leaf, leafKey, AlgSHA256, AlgRSASHA256)
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		doc, err := Parse(raw)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := signer.SignEnveloped(doc, doc.Root()); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyXAdES_Facturae(b *testing.B) {
	roots, leaf, leafKey := benchCertAndKey(b)
	raw := benchFacturaeXML(25)
	doc, err := Parse(raw)
	if err != nil {
		b.Fatal(err)
	}
	signer := facturaeShapedSigner(leaf, leafKey, AlgSHA256, AlgRSASHA256)
	sigEl, err := signer.SignEnveloped(doc, doc.Root())
	if err != nil {
		b.Fatal(err)
	}
	signedBytes, err := doc.Bytes()
	if err != nil {
		b.Fatal(err)
	}
	_ = sigEl
	parsedDoc, err := Parse(signedBytes)
	if err != nil {
		b.Fatal(err)
	}
	sig := FindSignatures(parsedDoc.Root())[0]
	verifier := &Verifier{Roots: roots, Policy: FacturaePolicy(false), Now: fixedNow(tNow)}
	b.SetBytes(int64(len(signedBytes)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, err := verifier.VerifyXAdES(parsedDoc, sig)
		if err != nil {
			b.Fatal(err)
		}
		_ = res
	}
}

func BenchmarkValidate_UBL200KB(b *testing.B) {
	roots, leaf, leafKey := benchCertAndKey(b)
	raw := benchUBL200KBXML()
	doc, err := Parse(raw)
	if err != nil {
		b.Fatal(err)
	}
	signer := &Signer{
		Key:   leafKey,
		Certs: []*x509.Certificate{leaf},
		XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
	}
	if _, err := signer.SignEnveloped(doc, doc.Root()); err != nil {
		b.Fatal(err)
	}
	signedBytes, err := doc.Bytes()
	if err != nil {
		b.Fatal(err)
	}
	parsedDoc, err := Parse(signedBytes)
	if err != nil {
		b.Fatal(err)
	}
	sig := FindSignatures(parsedDoc.Root())[0]
	verifier := &Verifier{Roots: roots, Policy: EIDASPolicy(), Now: fixedNow(tNow)}
	b.SetBytes(int64(len(signedBytes)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		rep := verifier.Validate(parsedDoc, sig, ProcessBasic)
		if rep.Indication != Passed {
			b.Fatalf("Validate = %s/%s (%s)", rep.Indication, rep.SubIndication, rep.Detail)
		}
	}
}
