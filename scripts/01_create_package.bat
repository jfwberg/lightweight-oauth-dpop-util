REM *****************************
REM        PACKAGE CREATION   
REM *****************************

REM Package Create Config
SET devHub=devHubAlias
SET packageName=Lightweight - OAuth DPoP Util
SET packageDescription=Reusable OAuth 2.0 DPoP proofs, certificate key identities, Named Credential formulas, and isolated nonce storage for Salesforce.
SET packageType=Managed
SET packagePath=force-app/package

REM Package Config
SET packageId=0HoP3000000026fKAA
SET packageVersionId=04tP3000002MBTVIA4

REM Create package
sf package create --name "%packageName%" --description "%packageDescription%" --package-type "%packageType%" --path "%packagePath%" --target-dev-hub %devHub%

REM Create package version
sf package version create --package "%packageName%"  --target-dev-hub %devHub% --code-coverage --installation-key-bypass --wait 30

REM Delete package
sf package:delete -p %packageId% --target-dev-hub %devHub% --no-prompt

REM Delete package version
sf package:version:delete -p %packageVersionId% --target-dev-hub %devHub% --no-prompt

REM Promote package
sf package:version:promote -p %packageVersionId% --target-dev-hub %devHub% --no-prompt

