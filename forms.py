"""WTForms form definitions.

Using Flask-WTF forms gives us CSRF protection and server-side validation for
free on every POST endpoint that renders a template.
"""

from flask_wtf import FlaskForm
from wtforms import BooleanField, PasswordField, StringField, SubmitField
from wtforms.validators import (
    DataRequired,
    Email,
    EqualTo,
    Length,
    Regexp,
    ValidationError,
)


class RegistrationForm(FlaskForm):
    """New-account registration form."""

    username = StringField(
        "Username",
        validators=[DataRequired(), Length(min=3, max=80)],
    )
    email = StringField(
        "Email",
        validators=[DataRequired(), Email(), Length(max=255)],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(),
            Length(min=8, max=128),
            Regexp(r".*[A-Za-z].*", message="Password must contain a letter."),
            Regexp(r".*\d.*", message="Password must contain a number."),
        ],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[DataRequired(), EqualTo("password", message="Passwords must match.")],
    )
    submit = SubmitField("Create Account")


class LoginForm(FlaskForm):
    """Existing-account login form."""

    username = StringField("Username", validators=[DataRequired(), Length(max=80)])
    password = PasswordField("Password", validators=[DataRequired()])
    remember = BooleanField("Remember me")
    submit = SubmitField("Sign In")


class ScanForm(FlaskForm):
    """Form used to submit a new website scan."""

    url = StringField(
        "Website URL",
        validators=[DataRequired(), Length(max=500)],
    )
    submit = SubmitField("Scan")

    def validate_url(self, field):
        """Reject obviously malformed input before the scanner runs."""
        value = field.data.strip()
        if " " in value:
            raise ValidationError("URL must not contain spaces.")
