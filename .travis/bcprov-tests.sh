#!/bin/bash
# Seal: compile and run the bcprov (core + prov) JUnit suites against the jar
# built by `ant -f ant/jdk15+.xml build-provider`.
#
# `ant -f ant/jdk15+.xml test` compiles the whole cert/cms/pkix/tls/mail test
# tree (needs javax.mail etc. and is outside bcprov), so the bcprov suites are
# compiled out of the Ant staging dir build/jdk1.5 with -sourcepath and run one
# junit.textui.TestRunner invocation per suite, the built jar first on the
# classpath.
set -u

ROOT=$(pwd)
STAGE=$ROOT/build/jdk1.5
JAR=$(ls $ROOT/build/artifacts/jdk1.5/jars/bcprov-jdk15on-*.jar | head -1)
JUNIT=$ROOT/libs/junit.jar
OUT=$ROOT/build/seal-test-classes

echo "Testing jar: $JAR"
java -version 2>&1

SUITES="
org.bouncycastle.crypto.test.AllTests
org.bouncycastle.crypto.agreement.test.AllTests
org.bouncycastle.crypto.ec.test.AllTests
org.bouncycastle.crypto.prng.test.AllTests
org.bouncycastle.asn1.test.AllTests
org.bouncycastle.util.encoders.test.AllTests
org.bouncycastle.util.utiltest.AllTests
org.bouncycastle.math.test.AllTests
org.bouncycastle.math.raw.test.AllTests
org.bouncycastle.math.ec.test.AllTests
org.bouncycastle.pqc.crypto.lms.AllTests
org.bouncycastle.pqc.crypto.test.AllTests
org.bouncycastle.pqc.jcajce.provider.test.AllTests
org.bouncycastle.jce.provider.test.AllTests
org.bouncycastle.jce.provider.test.nist.AllTests
org.bouncycastle.jcajce.provider.test.AllTests
org.bouncycastle.ldap.test.AllTests
"

rm -rf "$OUT"
mkdir -p "$OUT"

FILES=""
for s in $SUITES; do
    pkgdir=$(echo "${s%.AllTests}" | tr . /)
    FILES="$FILES $(ls $STAGE/$pkgdir/*.java)"
done

echo "Compiling test sources..."
javac -nowarn -encoding UTF-8 -J-Xmx1500m -d "$OUT" \
    -classpath "$JAR:$JUNIT" -sourcepath "$STAGE" $FILES 2>&1 | grep -v '^Note:' | tail -50
if [ "${PIPESTATUS[0]}" -ne 0 ]; then
    echo "TEST COMPILATION FAILED"
    exit 1
fi

# test resources (vectors, PKITS) next to the classes
cp -r "$ROOT/core/src/test/resources/." "$OUT/"
cp -r "$ROOT/prov/src/test/resources/." "$OUT/"

SUMMARY=""
FAILED=0
TOTAL=0
for s in $SUITES; do
    echo "================================================================"
    echo "Running $s"
    echo "================================================================"
    LOG=$(mktemp)
    java -Xmx1500m -Dbc.test.data.home="$ROOT/core/src/test/data" \
        -cp "$JAR:$OUT:$JUNIT" junit.textui.TestRunner "$s" 2>&1 | tee "$LOG"
    rc=${PIPESTATUS[0]}
    if [ $rc -eq 0 ]; then
        n=$(grep -oE '^OK \(([0-9]+) tests?\)' "$LOG" | grep -oE '[0-9]+' | tail -1)
        TOTAL=$((TOTAL + ${n:-0}))
        SUMMARY="$SUMMARY
PASSED  $s : ${n:-?} tests"
    else
        FAILED=$((FAILED + 1))
        SUMMARY="$SUMMARY
FAILED  $s : $(grep -E '^Tests run:' "$LOG" | tail -1)"
    fi
    rm -f "$LOG"
done

echo
echo "================================================================"
echo "BCPROV TEST SUMMARY (JUnit textui, per suite)"
echo "================================================================"
echo "$SUMMARY"
echo
echo "Total tests passed: $TOTAL"
echo "Suites failed: $FAILED"
echo "Skipped: none of the listed suites skips tests. Not run: org.bouncycastle.jce.provider.test.X509LDAPCertStoreTest - not part of any upstream AllTests/RegressionTest suite; it queries public LDAP servers (pksldap.tttc.de, directory.d-trust.de, dir.signtrust.de)."
if [ $FAILED -ne 0 ]; then
    exit 1
fi
