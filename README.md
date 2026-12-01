# Face-Based Steganography Web Application

A secure web application that allows users to hide sensitive data within images using steganography, with face recognition for authentication.

## Features

- **Face Recognition Authentication**: Users can register and login using facial recognition
- **Steganography**: Hide text, images, or audio files within other images
- **Secure Encryption**: Data is encrypted using facial embeddings as keys
- **User Dashboard**: Manage encoded files and view activity logs
- **No Passwords Required**: Facial recognition eliminates the need for passwords

## Installation

1. Clone the repository
2. Install dependencies: `pip install -r requirements.txt`
3. Install MongoDB and ensure it's running
4. Set up environment variables in `.env` file
5. Run the application: `python app.py`

## Dependencies

- Flask: Web framework
- OpenCV: Computer vision and image processing
- face-recognition: Facial recognition library
- Pillow: Image processing
- Cryptography: Data encryption
- PyMongo: MongoDB driver

## Usage

1. **Register**: Create an account by providing your details and enrolling your face
2. **Encode**: Hide secret data in an image by uploading a cover image and your secret content
3. **Decode**: Extract hidden content from an image using facial authentication
4. **Dashboard**: View your encoded files and activity history

## Security Features

- Facial recognition with liveness detection
- AES encryption of hidden data
- Facial embeddings used as encryption keys
- Activity logging for security monitoring

## File Structure

## API Endpoints

- `/` - Home page
- `/register` - User registration
- `/login` - User login
- `/encode` - Encode data into an image
- `/decode` - Decode data from an image
- `/dashboard` - User dashboard
- `/download/<filename>` - Download files

## Limitations

- Currently supports only PNG images for steganography
- Face recognition accuracy depends on lighting and camera quality
- Maximum file size limit for uploads

## Future Enhancements

- Support for more file formats
- Multi-user access to encoded files
- Mobile app version
- Cloud storage integration
- Advanced anti-spoofing measures