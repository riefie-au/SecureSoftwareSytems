from pydantic import BaseModel, EmailStr, Field

class UserRegister(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
class UserLogin(BaseModel):
    email: EmailStr
    password: str
    totp_code: str = Field(pattern=r"^\d{6}$") #adds a field for the TOTP code with a regex pattern to ensure it is 6 digits
class TOTPVerify(BaseModel): #TOTP verification schema for validating the TOTP code during login or other sensitive operations
    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")
class TOTPEnrolStart(BaseModel): #TOTP enrolment start schema for initiating the TOTP enrolment process
    email: EmailStr
    password: str
class TOTPEnrolConfirm(BaseModel): #TOTP enrolment confirmation schema for confirming the TOTP enrolment with the provided code
    email: EmailStr
    password: str
    code: str = Field(pattern=r"^\d{6}$") 